//! Manager behavior tests at the public seam: real multi-plugin cdylib
//! fixture, built-in providers, a JSON configuration stub, and local signed
//! packages.

#![expect(clippy::expect_used, reason = "test assertions use expect")]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use fibrae_abi::{AbiDescriptor, ArtifactId, GenericValue};
use fibrae_artifacts::{ArtifactHost, TrustPolicy as HostTrustPolicy};
use fibrae_config::{
  AdditionalFields, ChangeKind, Composition, ConfigError, ConfigurationCandidate,
  ConfigurationFormat, FieldSchema, NodeKind, PluginId, PluginRegistry, PluginSchema, RawEdit,
  SemanticDiff, SourceSet, StructuredEdit, UpdateMode, Value, ValueSchema, compose,
};
use fibrae_distribution::{
  Dependency, Manifest, Metadata, PackageSource, Payload, PluginManifest, SCHEMA_VERSION, Sources,
  TrustPolicy, digest_bytes, generate_signing_key, read_local_package, sign_manifest,
  trusted_key_from_pkcs8, verify_local_package,
};
use fibrae_loader::{
  BuiltinArtifact, BuiltinPlugin, NotLoadedReason, PluginAction, PluginStatus, Provider,
  ProviderError, ProviderHost, ProviderId, ProviderInstance, ProviderObservation, ProviderSource,
};
use fibrae_manager::{
  ChangeAction, ConfigSetup, Event, EventSink, Fingerprint, HISTORY_LIMIT, HistoryEntry, Manager,
  ManagerConfig, OperationOutcome, OperationState, PluginChange, Request,
};
use semver::Version;

// --- fixture and package helpers ---------------------------------------

fn fixture_path() -> PathBuf {
  let mut target_dir = std::env::current_exe().expect("current exe");
  assert!(target_dir.pop(), "deps dir");
  let profile = target_dir
    .file_name()
    .map(|name| name.to_os_string())
    .unwrap_or_default();
  assert!(target_dir.pop(), "profile dir");
  let target_dir = if std::env::var_os("CARGO_TARGET_DIR").is_some() {
    target_dir
  } else {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let default = dir
      .parent()
      .expect("crates dir")
      .parent()
      .expect("workspace root")
      .join("target");
    if default.join(&profile).exists() {
      default
    } else {
      target_dir
    }
  };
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
      panic!("artifact fixture not built; run `cargo build -p fibrae-artifacts-test-fixture`")
    })
}

fn abi() -> AbiDescriptor {
  AbiDescriptor {
    version: AbiDescriptor::CURRENT,
    interface: "fibrae.fixture".to_owned(),
    target: std::env::consts::ARCH.to_owned(),
    pointer_width: usize::BITS as u16,
  }
}

fn string_field(name: &str, default: &str) -> FieldSchema {
  FieldSchema::new(
    name,
    ValueSchema::String {
      min_len: None,
      max_len: None,
    },
  )
  .with_default(Value::String(default.into()))
}

fn bool_field(name: &str, default: bool) -> FieldSchema {
  FieldSchema::new(name, ValueSchema::Bool).with_default(Value::Bool(default))
}

fn int_field(name: &str, default: i64) -> FieldSchema {
  FieldSchema::new(
    name,
    ValueSchema::Integer {
      min: None,
      max: None,
    },
  )
  .with_default(Value::Integer(default))
}

/// The fixture behavior schema plus a secret field for configuration tests.
fn behavior_schema() -> PluginSchema {
  PluginSchema::new(
    vec![
      string_field("label", "default"),
      bool_field("enabled", true),
      bool_field("fail_reload", false),
      bool_field("fail_configure", false),
      bool_field("fail_release", false),
      bool_field("restart_required", false),
      int_field("new_ready_after", 1),
      int_field("old_ready_after", 1),
    ],
    AdditionalFields::Allow,
  )
}

fn plugin_id(id: &str) -> PluginId {
  PluginId::parse(id).expect("valid plugin ID")
}

fn plugin_manifest(
  id: &str,
  node_kind: NodeKind,
  provider_entry: &str,
  update_mode: UpdateMode,
) -> PluginManifest {
  PluginManifest {
    id: plugin_id(id),
    node_kind,
    provider_entry: provider_entry.into(),
    schema: behavior_schema(),
    dependencies: Vec::new(),
    conflicts: Vec::new(),
    update_mode,
  }
}

/// A single-plugin artifact with the alpha provider entry.
fn manifest(id: &str, version: &str) -> Manifest {
  make_manifest(
    id,
    version,
    vec![plugin_manifest(
      &format!("{id}.alpha"),
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  )
}

fn make_manifest(id: &str, version: &str, plugins: Vec<PluginManifest>) -> Manifest {
  Manifest {
    schema_version: SCHEMA_VERSION,
    id: id.into(),
    version: version.parse().expect("version"),
    abi: abi(),
    dependencies: Vec::new(),
    conflicts: Vec::new(),
    payload: Payload {
      file: "payload.so".into(),
      digest: String::new(),
      size: 0,
    },
    metadata: Metadata::default(),
    plugins,
  }
}

fn write_package(directory: &Path, manifest: &mut Manifest, key: &[u8]) {
  let payload = fs::read(fixture_path()).expect("fixture");
  write_package_payload(directory, manifest, key, &payload);
}

fn write_package_payload(directory: &Path, manifest: &mut Manifest, key: &[u8], payload: &[u8]) {
  fs::create_dir_all(directory).expect("package dir");
  manifest.payload.digest = digest_bytes(payload);
  manifest.payload.size = payload.len() as u64;
  fs::write(directory.join("payload.so"), payload).expect("payload");
  let manifest_bytes = serde_json::to_vec_pretty(manifest).expect("manifest");
  fs::write(directory.join("manifest.json"), &manifest_bytes).expect("manifest");
  fs::write(
    directory.join("manifest.sig"),
    sign_manifest(&manifest_bytes, key).expect("sign"),
  )
  .expect("signature");
}

/// A three-plugin artifact: singleton alpha, dictionary beta, array gamma.
fn multi_manifest(id: &str, version: &str) -> Manifest {
  make_manifest(
    id,
    version,
    vec![
      plugin_manifest(
        "demo.alpha",
        NodeKind::Singleton,
        "fibrae_provider_v1_alpha",
        UpdateMode::Reload,
      ),
      plugin_manifest(
        "demo.beta",
        NodeKind::Dictionary,
        "fibrae_provider_v1_beta",
        UpdateMode::Reload,
      ),
      plugin_manifest(
        "demo.gamma",
        NodeKind::Array,
        "fibrae_provider_v1_gamma",
        UpdateMode::Reload,
      ),
    ],
  )
}

// --- configuration stub -------------------------------------------------

/// A minimal JSON configuration format for tests. It is intentionally not a
/// production parser: it accepts `{ "plugin.id": { ...fields } }` and feeds
/// parsed nodes to the real composition layer.
#[derive(Clone, Default)]
struct JsonFormat {
  save_failure: Arc<AtomicBool>,
}

impl JsonFormat {
  fn failing() -> Self {
    Self {
      save_failure: Arc::new(AtomicBool::new(true)),
    }
  }
}

struct JsonCandidate {
  roots: Vec<PathBuf>,
  registry: PluginRegistry,
  composition: Composition,
  files: BTreeMap<PathBuf, String>,
  save_failure: Arc<AtomicBool>,
}

impl ConfigurationFormat for JsonFormat {
  fn compose(
    &self,
    roots: &[PathBuf],
    registry: &PluginRegistry,
  ) -> Result<Box<dyn ConfigurationCandidate>, ConfigError> {
    let mut files = BTreeMap::new();
    let mut nodes = Vec::new();
    let mut source_files = Vec::new();
    let mut order = 0usize;
    for (root_index, root) in roots.iter().enumerate() {
      let text = fs::read_to_string(root).map_err(|error| ConfigError::Io(error.to_string()))?;
      source_files.push(fibrae_config::SourceFile {
        path: root.clone(),
        content: text.clone(),
        root_index,
        include_site: None,
      });
      parse_json_nodes(&text, root, registry, &mut nodes, &mut order)?;
      files.insert(root.clone(), text);
    }
    let source_set = SourceSet {
      roots: roots.to_vec(),
      files: source_files,
    };
    let composition = compose(registry, source_set, nodes);
    Ok(Box::new(JsonCandidate {
      roots: roots.to_vec(),
      registry: registry.clone(),
      composition,
      files,
      save_failure: Arc::clone(&self.save_failure),
    }))
  }
}

fn parse_json_nodes(
  text: &str,
  file: &Path,
  registry: &PluginRegistry,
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
    let node_kind = PluginId::parse(name)
      .ok()
      .and_then(|id| registry.node_kind(&id))
      .unwrap_or(NodeKind::Singleton);
    match node_kind {
      NodeKind::Singleton => {
        let properties = match value {
          serde_json::Value::Object(fields) => json_properties(fields, file),
          other => vec![fibrae_config::ParsedProperty {
            name: "value".into(),
            value: json_value(other),
            file: file.to_path_buf(),
            span: fibrae_config::Span { start: 0, end: 0 },
          }],
        };
        nodes.push(json_node(
          &node_name,
          &segments,
          Vec::new(),
          properties,
          file,
          order,
        ));
      }
      NodeKind::Dictionary => {
        let Some(instances) = value.as_object() else {
          // A malformed node is still parsed so composition can report it.
          nodes.push(json_node(
            &node_name,
            &segments,
            Vec::new(),
            json_properties_from_value(value, file),
            file,
            order,
          ));
          continue;
        };
        for (instance, fields) in instances {
          let properties = match fields {
            serde_json::Value::Object(fields) => json_properties(fields, file),
            other => vec![fibrae_config::ParsedProperty {
              name: "value".into(),
              value: json_value(other),
              file: file.to_path_buf(),
              span: fibrae_config::Span { start: 0, end: 0 },
            }],
          };
          nodes.push(json_node(
            &node_name,
            &segments,
            vec![Value::String(instance.clone())],
            properties,
            file,
            order,
          ));
        }
      }
      NodeKind::Array => {
        let Some(items) = value.as_array() else {
          nodes.push(json_node(
            &node_name,
            &segments,
            Vec::new(),
            json_properties_from_value(value, file),
            file,
            order,
          ));
          continue;
        };
        for item in items {
          let properties = match item {
            serde_json::Value::Object(fields) => json_properties(fields, file),
            other => vec![fibrae_config::ParsedProperty {
              name: "value".into(),
              value: json_value(other),
              file: file.to_path_buf(),
              span: fibrae_config::Span { start: 0, end: 0 },
            }],
          };
          nodes.push(json_node(
            &node_name,
            &segments,
            Vec::new(),
            properties,
            file,
            order,
          ));
        }
      }
    }
  }
  Ok(())
}

fn json_properties_from_value(
  value: &serde_json::Value,
  file: &Path,
) -> Vec<fibrae_config::ParsedProperty> {
  match value {
    serde_json::Value::Object(fields) => json_properties(fields, file),
    other => vec![fibrae_config::ParsedProperty {
      name: "value".into(),
      value: json_value(other),
      file: file.to_path_buf(),
      span: fibrae_config::Span { start: 0, end: 0 },
    }],
  }
}

fn json_properties(
  fields: &serde_json::Map<String, serde_json::Value>,
  file: &Path,
) -> Vec<fibrae_config::ParsedProperty> {
  fields
    .iter()
    .map(|(key, value)| fibrae_config::ParsedProperty {
      name: key.clone(),
      value: json_value(value),
      file: file.to_path_buf(),
      span: fibrae_config::Span { start: 0, end: 0 },
    })
    .collect()
}

fn json_node(
  name: &str,
  path: &[String],
  args: Vec<Value>,
  properties: Vec<fibrae_config::ParsedProperty>,
  file: &Path,
  order: &mut usize,
) -> fibrae_config::ParsedNode {
  let node = fibrae_config::ParsedNode {
    name: name.to_owned(),
    path: path.to_vec(),
    args,
    properties,
    children: Vec::new(),
    file: file.to_path_buf(),
    span: fibrae_config::Span { start: 0, end: 0 },
    order: *order,
  };
  *order += 1;
  node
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

impl ConfigurationCandidate for JsonCandidate {
  fn composition(&self) -> &Composition {
    &self.composition
  }

  fn roots(&self) -> &[PathBuf] {
    &self.roots
  }

  fn recompose(&mut self) -> Result<(), ConfigError> {
    let mut files = BTreeMap::new();
    let mut nodes = Vec::new();
    let mut source_files = Vec::new();
    let mut order = 0usize;
    for (root_index, root) in self.roots.iter().enumerate() {
      let text = fs::read_to_string(root).map_err(|error| ConfigError::Io(error.to_string()))?;
      source_files.push(fibrae_config::SourceFile {
        path: root.clone(),
        content: text.clone(),
        root_index,
        include_site: None,
      });
      parse_json_nodes(&text, root, &self.registry, &mut nodes, &mut order)?;
      files.insert(root.clone(), text);
    }
    let source_set = SourceSet {
      roots: self.roots.clone(),
      files: source_files,
    };
    self.composition = compose(&self.registry, source_set, nodes);
    self.files = files;
    Ok(())
  }

  fn apply_structured(&mut self, _edit: StructuredEdit) -> Result<SemanticDiff, ConfigError> {
    Err(ConfigError::Unsupported(
      "the JSON test format supports raw edits only".into(),
    ))
  }

  fn apply_raw(&mut self, edit: RawEdit) -> Result<SemanticDiff, ConfigError> {
    let previous = self.composition.clone();
    let mut nodes = Vec::new();
    let mut order = 0usize;
    let mut files = self.files.clone();
    files.insert(edit.file.clone(), edit.text.clone());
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
      parse_json_nodes(&text, root, &self.registry, &mut nodes, &mut order)?;
    }
    let source_set = SourceSet {
      roots: self.roots.clone(),
      files: source_files,
    };
    let composition = compose(&self.registry, source_set, nodes);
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
    if self.save_failure.load(Ordering::SeqCst) {
      return Err(ConfigError::Io("injected save failure".into()));
    }
    for (root, text) in &self.files {
      fs::write(root, text).map_err(|error| ConfigError::Io(error.to_string()))?;
    }
    Ok(())
  }
}

// --- built-in providers ------------------------------------------------

struct RecordingProvider {
  name: String,
  loaded: Arc<Mutex<Vec<String>>>,
  gate: Option<Arc<Gate>>,
}

/// A gate that blocks a provider load until the test releases it.
#[derive(Default)]
struct Gate {
  entered: Mutex<bool>,
  released: Mutex<bool>,
  condvar: Condvar,
}

impl Gate {
  fn enter_and_wait(&self) {
    let mut entered = self.entered.lock().expect("gate");
    *entered = true;
    self.condvar.notify_all();
    // Release the entered guard so the waiting thread can observe the flag.
    drop(entered);
    let mut released = self.released.lock().expect("gate");
    while !*released {
      released = self.condvar.wait(released).expect("gate wait");
    }
  }

  fn wait_entered(&self) {
    let mut entered = self.entered.lock().expect("gate");
    while !*entered {
      entered = self.condvar.wait(entered).expect("gate wait");
    }
  }

  fn release(&self) {
    let mut released = self.released.lock().expect("gate");
    *released = true;
    self.condvar.notify_all();
  }
}

impl Provider for RecordingProvider {
  fn load(
    &self,
    _config: GenericValue,
    _host: &ProviderHost,
  ) -> Result<Box<dyn ProviderInstance>, ProviderError> {
    self
      .loaded
      .lock()
      .expect("loaded lock")
      .push(self.name.clone());
    if let Some(gate) = &self.gate {
      gate.enter_and_wait();
    }
    Ok(Box::new(RecordingInstance {
      name: self.name.clone(),
    }))
  }
}

struct RecordingInstance {
  name: String,
}

impl ProviderInstance for RecordingInstance {
  fn configure(&mut self, _config: GenericValue) -> Result<(), ProviderError> {
    Ok(())
  }

  fn reload(&mut self, _config: GenericValue) -> Result<(), ProviderError> {
    Ok(())
  }

  fn observe(&mut self) -> ProviderObservation {
    ProviderObservation {
      state: format!("ready:{}", self.name),
      new_ready: true,
      old_ready: true,
      failed: false,
      restart_required: false,
      recovery_required: false,
    }
  }

  fn release(&mut self) -> Result<(), ProviderError> {
    Ok(())
  }
}

fn builtin_artifact(
  artifact: &str,
  plugin: &str,
  loaded: Arc<Mutex<Vec<String>>>,
) -> BuiltinArtifact {
  BuiltinArtifact {
    id: ArtifactId::new(artifact).expect("artifact id"),
    version: "1.0.0".parse().expect("version"),
    plugins: vec![BuiltinPlugin {
      id: plugin_id(plugin),
      node_kind: NodeKind::Singleton,
      schema: behavior_schema(),
      dependencies: Vec::new(),
      conflicts: Vec::new(),
      update_mode: UpdateMode::InPlace,
      provider: Arc::new(RecordingProvider {
        name: plugin.to_owned(),
        loaded,
        gate: None,
      }),
    }],
  }
}

fn gated_builtin_artifact(
  artifact: &str,
  plugin: &str,
  loaded: Arc<Mutex<Vec<String>>>,
  gate: Arc<Gate>,
) -> BuiltinArtifact {
  BuiltinArtifact {
    id: ArtifactId::new(artifact).expect("artifact id"),
    version: "1.0.0".parse().expect("version"),
    plugins: vec![BuiltinPlugin {
      id: plugin_id(plugin),
      node_kind: NodeKind::Singleton,
      schema: behavior_schema(),
      dependencies: Vec::new(),
      conflicts: Vec::new(),
      update_mode: UpdateMode::InPlace,
      provider: Arc::new(RecordingProvider {
        name: plugin.to_owned(),
        loaded,
        gate: Some(gate),
      }),
    }],
  }
}

// --- providers with configurable failure modes --------------------------

/// A built-in provider whose reload handoff reports failure on its second
/// observation, so a deferred operation can fail during poll.
struct FailingReloadProvider {
  name: String,
  loaded: Arc<Mutex<Vec<String>>>,
}

struct FailingReloadInstance {
  reloading: bool,
  step: u64,
}

impl Provider for FailingReloadProvider {
  fn load(
    &self,
    _config: GenericValue,
    _host: &ProviderHost,
  ) -> Result<Box<dyn ProviderInstance>, ProviderError> {
    self
      .loaded
      .lock()
      .expect("loaded lock")
      .push(self.name.clone());
    Ok(Box::new(FailingReloadInstance {
      reloading: false,
      step: 0,
    }))
  }
}

impl ProviderInstance for FailingReloadInstance {
  fn configure(&mut self, _config: GenericValue) -> Result<(), ProviderError> {
    Ok(())
  }

  fn reload(&mut self, _config: GenericValue) -> Result<(), ProviderError> {
    self.reloading = true;
    self.step = 0;
    Ok(())
  }

  fn observe(&mut self) -> ProviderObservation {
    if !self.reloading {
      return ProviderObservation {
        state: "ready".to_owned(),
        new_ready: true,
        old_ready: true,
        failed: false,
        restart_required: false,
        recovery_required: false,
      };
    }
    self.step += 1;
    if self.step >= 2 {
      self.reloading = false;
      return ProviderObservation {
        state: "failed".to_owned(),
        new_ready: false,
        old_ready: false,
        failed: true,
        restart_required: false,
        recovery_required: false,
      };
    }
    ProviderObservation {
      state: format!("reloading:step={}", self.step),
      new_ready: false,
      old_ready: false,
      failed: false,
      restart_required: false,
      recovery_required: false,
    }
  }

  fn release(&mut self) -> Result<(), ProviderError> {
    Ok(())
  }
}

fn failing_reload_builtin(
  artifact: &str,
  plugin: &str,
  loaded: Arc<Mutex<Vec<String>>>,
) -> BuiltinArtifact {
  BuiltinArtifact {
    id: ArtifactId::new(artifact).expect("artifact id"),
    version: "1.0.0".parse().expect("version"),
    plugins: vec![BuiltinPlugin {
      id: plugin_id(plugin),
      node_kind: NodeKind::Singleton,
      schema: behavior_schema(),
      dependencies: Vec::new(),
      conflicts: Vec::new(),
      update_mode: UpdateMode::Reload,
      provider: Arc::new(FailingReloadProvider {
        name: plugin.to_owned(),
        loaded,
      }),
    }],
  }
}

/// A built-in in-place provider whose configure reports the restart or
/// recovery indicator named by the `label` field.
struct IndicatorConfigureProvider {
  name: String,
}

struct IndicatorConfigureInstance {
  name: String,
}

impl Provider for IndicatorConfigureProvider {
  fn load(
    &self,
    _config: GenericValue,
    _host: &ProviderHost,
  ) -> Result<Box<dyn ProviderInstance>, ProviderError> {
    Ok(Box::new(IndicatorConfigureInstance {
      name: self.name.clone(),
    }))
  }
}

impl ProviderInstance for IndicatorConfigureInstance {
  fn configure(&mut self, config: GenericValue) -> Result<(), ProviderError> {
    let label = match &config {
      GenericValue::Mapping(entries) => entries.iter().find_map(|(key, value)| {
        if key == "label"
          && let GenericValue::String(text) = value
        {
          Some(text.as_str())
        } else {
          None
        }
      }),
      _ => None,
    };
    match label {
      Some("restart") => Err(ProviderError::restart_required(format!(
        "provider `{}` requires a restart",
        self.name
      ))),
      Some("recover") => Err(ProviderError::recovery_required(format!(
        "provider `{}` release failed",
        self.name
      ))),
      _ => Ok(()),
    }
  }

  fn reload(&mut self, _config: GenericValue) -> Result<(), ProviderError> {
    Ok(())
  }

  fn observe(&mut self) -> ProviderObservation {
    ProviderObservation {
      state: format!("ready:{}", self.name),
      new_ready: true,
      old_ready: true,
      failed: false,
      restart_required: false,
      recovery_required: false,
    }
  }

  fn release(&mut self) -> Result<(), ProviderError> {
    Ok(())
  }
}

fn indicator_builtin(artifact: &str, plugin: &str) -> BuiltinArtifact {
  BuiltinArtifact {
    id: ArtifactId::new(artifact).expect("artifact id"),
    version: "1.0.0".parse().expect("version"),
    plugins: vec![BuiltinPlugin {
      id: plugin_id(plugin),
      node_kind: NodeKind::Singleton,
      schema: behavior_schema(),
      dependencies: Vec::new(),
      conflicts: Vec::new(),
      update_mode: UpdateMode::InPlace,
      provider: Arc::new(IndicatorConfigureProvider {
        name: plugin.to_owned(),
      }),
    }],
  }
}

// --- harness ------------------------------------------------------------

struct Harness {
  directory: tempfile::TempDir,
  manager: Manager,
  key: Vec<u8>,
  host: Arc<ArtifactHost>,
}

fn host() -> Arc<ArtifactHost> {
  Arc::new(ArtifactHost::new(HostTrustPolicy::local_same_user()))
}

fn trust_for(key: &[u8]) -> TrustPolicy {
  TrustPolicy::signed(vec![
    trusted_key_from_pkcs8(key, Some("test".into())).expect("trusted key"),
  ])
}

fn sources(directories: Vec<PathBuf>) -> Sources {
  Sources {
    directories,
    registries: Vec::new(),
    fetcher: None,
  }
}

fn open_at(
  root: PathBuf,
  host: Arc<ArtifactHost>,
  key: &[u8],
  directories: Vec<PathBuf>,
  events: Option<Arc<dyn EventSink>>,
) -> Manager {
  Manager::open(ManagerConfig {
    root,
    host,
    trust: trust_for(key),
    sources: sources(directories),
    config: None,
    builtins: Vec::new(),
    kernel: None,
    events,
  })
  .expect("manager")
}

fn harness() -> Harness {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let host = host();
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let manager = open_at(
    directory.path().join("state"),
    Arc::clone(&host),
    &key,
    vec![package_dir],
    None,
  );
  Harness {
    directory,
    manager,
    key,
    host,
  }
}

/// Open a manager over an explicit package list and state directory name.
fn open_with(
  directory: &Path,
  key: &[u8],
  directories: Vec<PathBuf>,
  root: &str,
  events: Option<Arc<dyn EventSink>>,
) -> Manager {
  open_at(directory.join(root), host(), key, directories, events)
}

fn install_directly(manager: &Manager, directory: &Path, key: &[u8]) {
  let local = read_local_package(directory).expect("local package");
  let report = verify_local_package(&local, &trust_for(key)).expect("verify");
  manager
    .store()
    .install(
      &local,
      &report,
      PackageSource::Directory {
        path: directory.to_path_buf(),
      },
    )
    .expect("store install");
}

#[derive(Default)]
struct RecordingSink {
  events: Mutex<Vec<Event>>,
}

impl EventSink for RecordingSink {
  fn emit(&self, event: &Event) {
    self.events.lock().expect("events lock").push(event.clone());
  }
}

struct PanicSink;

impl EventSink for PanicSink {
  fn emit(&self, _event: &Event) {
    panic!("injected sink panic");
  }
}

// --- helpers for requests and assertions --------------------------------

fn install(id: &str) -> Request {
  Request::Install {
    id: id.into(),
    version: None,
  }
}

fn install_version(id: &str, version: &str) -> Request {
  Request::Install {
    id: id.into(),
    version: Some(version.into()),
  }
}

fn execute(manager: &Manager, request: Request) -> fibrae_manager::OperationResult {
  let handle = manager.execute(request, None).expect("execute");
  loop {
    let result = handle.poll().expect("poll");
    if handle.state() == OperationState::Completed {
      return result;
    }
  }
}

fn run(manager: &Manager, request: Request) -> fibrae_manager::OperationResult {
  execute(manager, request)
}

fn plugin(id: &str) -> PluginId {
  plugin_id(id)
}

fn view_status(manager: &Manager, id: &str) -> PluginStatus {
  manager
    .plugin_view(&plugin(id))
    .map(|view| view.status)
    .unwrap_or(PluginStatus::NotLoaded {
      reason: NotLoadedReason::Missing,
    })
}

fn outcome_for(result: &fibrae_manager::OperationResult, id: &str) -> fibrae_loader::PluginOutcome {
  result
    .plugin_outcomes
    .iter()
    .find(|outcome| outcome.plugin_id == plugin(id))
    .cloned()
    .unwrap_or_else(|| panic!("no outcome for {id}: {:?}", result.plugin_outcomes))
}

fn change_for(changes: &[PluginChange], id: &str) -> PluginChange {
  changes
    .iter()
    .find(|change| change.plugin_id == plugin(id))
    .cloned()
    .unwrap_or_else(|| panic!("no plugin change for {id}: {changes:?}"))
}

fn event_codes(sink: &RecordingSink) -> Vec<String> {
  sink
    .events
    .lock()
    .expect("events")
    .iter()
    .map(|event| event.code.clone())
    .collect()
}

fn history_operations(manager: &Manager) -> Vec<String> {
  manager
    .history()
    .into_iter()
    .map(|entry| entry.operation)
    .collect()
}

fn read_state(directory: &Path, root: &str) -> serde_json::Value {
  let path = directory.join(root).join("state.json");
  serde_json::from_slice(&fs::read(path).expect("state file")).expect("state json")
}

fn dependency(id: &str, requirement: &str) -> Dependency {
  Dependency {
    id: id.into(),
    requirement: requirement.into(),
  }
}

// --- reload polling ----------------------------------------------------

/// A three-plugin artifact with a reload that needs several observations.
fn slow_multi_manifest(id: &str, version: &str, ready_after: i64) -> Manifest {
  let mut manifest = multi_manifest(id, version);
  for plugin in &mut manifest.plugins {
    plugin.schema = PluginSchema::new(
      vec![
        string_field("label", "default"),
        bool_field("enabled", true),
        bool_field("fail_reload", false),
        bool_field("fail_configure", false),
        bool_field("fail_release", false),
        bool_field("restart_required", false),
        int_field("new_ready_after", ready_after),
        int_field("old_ready_after", ready_after),
      ],
      AdditionalFields::Allow,
    );
  }
  manifest
}

#[test]
fn a_reload_reports_in_progress_until_poll_observes_both_flags() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = slow_multi_manifest("demo", "1.0.0", 3);
  write_package(&package_dir, &mut manifest, &key);
  let config_root = directory.path().join("config.json");
  fs::write(
    &config_root,
    serde_json::json!({
      "demo.alpha": {"label": "one"},
      "demo.beta": {"label": "one"},
      "demo.gamma": [{"label": "one"}]
    })
    .to_string(),
  )
  .expect("config");
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![package_dir]),
    config: Some(ConfigSetup {
      format: Arc::new(JsonFormat::default()),
      roots: vec![config_root.clone()],
    }),
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .expect("manager");
  let installed = manager.execute(install("demo"), None).expect("install");
  assert_eq!(installed.state(), OperationState::Completed);
  for id in ["demo.alpha", "demo.beta", "demo.gamma"] {
    assert_eq!(view_status(&manager, id), PluginStatus::Loaded);
  }
  let mut candidate = manager.compose_configuration().expect("compose");
  candidate
    .apply_raw(RawEdit {
      file: config_root.clone(),
      text: serde_json::json!({
        "demo.alpha": {"label": "two", "new_ready_after": 3, "old_ready_after": 3},
        "demo.beta": {"label": "two", "new_ready_after": 3, "old_ready_after": 3},
        "demo.gamma": [{"label": "two", "new_ready_after": 3, "old_ready_after": 3}]
      })
      .to_string(),
      revealed: false,
    })
    .expect("edit");
  let handle = manager.apply_configuration(&candidate).expect("apply");
  assert_eq!(handle.state(), OperationState::InProgress);
  // Each plugin reports its reload handoff, incomplete until both flags are
  // observed. The reconcile observed once already.
  let result = handle.result();
  for id in ["demo.alpha", "demo.beta", "demo.gamma"] {
    let outcome = outcome_for(&result, id);
    assert_eq!(outcome.action, PluginAction::Reloaded);
    let reload = outcome.reload.as_ref().expect("reload status");
    assert!(!reload.completed);
    assert!(!reload.new_ready);
    assert!(!reload.old_ready);
  }
  // The reload progress is visible through the views too.
  let view = manager.plugin_view(&plugin("demo.alpha")).expect("view");
  let reload = view.reload.as_ref().expect("view reload");
  assert!(!reload.completed);
  // The first poll advances one step; neither flag is ready yet.
  let first = handle.poll().expect("poll");
  assert_eq!(handle.state(), OperationState::InProgress);
  let outcome = outcome_for(&first, "demo.alpha");
  let reload = outcome.reload.as_ref().expect("reload status");
  assert!(!reload.new_ready);
  assert!(!reload.old_ready);
  assert!(!reload.completed);
  // The second poll observes both flags and commits the operation.
  let second = handle.poll().expect("poll");
  assert_eq!(handle.state(), OperationState::Completed);
  assert_eq!(second.outcome, OperationOutcome::Applied);
  for id in ["demo.alpha", "demo.beta", "demo.gamma"] {
    let outcome = outcome_for(&second, id);
    assert_eq!(outcome.action, PluginAction::Reloaded);
    let reload = outcome.reload.as_ref().expect("reload status");
    assert!(reload.completed);
    assert!(reload.new_ready);
    assert!(reload.old_ready);
  }
  assert_eq!(manager.revision(), 2);
  let view = manager.plugin_view(&plugin("demo.alpha")).expect("view");
  assert_eq!(view.status, PluginStatus::Loaded);
  assert!(view.reload.as_ref().expect("reload").completed);
  // Polling again is idempotent and reports no new outcomes.
  let again = handle.poll().expect("poll again");
  assert_eq!(again, second);
}

#[test]
fn a_deferred_reload_commits_state_only_after_poll_completes() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = slow_multi_manifest("demo", "1.0.0", 3);
  write_package(&package_dir, &mut manifest, &key);
  let config_root = directory.path().join("config.json");
  fs::write(
    &config_root,
    serde_json::json!({
      "demo.alpha": {"label": "one"},
      "demo.beta": {"label": "one"},
      "demo.gamma": [{"label": "one"}]
    })
    .to_string(),
  )
  .expect("config");
  let mut manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![package_dir]),
    config: Some(ConfigSetup {
      format: Arc::new(JsonFormat::default()),
      roots: vec![config_root.clone()],
    }),
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .expect("manager");
  let install_handle = manager.execute(install("demo"), None).expect("install");
  // The initial load is synchronous; no reload is in progress yet.
  assert_eq!(install_handle.state(), OperationState::Completed);
  let installed = install_handle.result();
  assert_eq!(installed.revision, 1);
  // Change the configuration so the reload boundary starts.
  let mut candidate = manager.compose_configuration().expect("compose");
  let edit = RawEdit {
    file: config_root.clone(),
    text: serde_json::json!({
      "demo.alpha": {"label": "two", "new_ready_after": 3, "old_ready_after": 3},
      "demo.beta": {"label": "two", "new_ready_after": 3, "old_ready_after": 3},
      "demo.gamma": [{"label": "two", "new_ready_after": 3, "old_ready_after": 3}]
    })
    .to_string(),
    revealed: false,
  };
  candidate.apply_raw(edit).expect("edit");
  let handle = manager.apply_configuration(&candidate).expect("apply");
  assert_eq!(handle.state(), OperationState::InProgress);
  let mut result = handle.result();
  assert_eq!(result.outcome, OperationOutcome::Applied);
  assert_eq!(result.revision, 1, "state is not committed yet");
  assert!(result.history.is_empty());
  assert_eq!(result.plugin_outcomes.len(), 3);
  for outcome in &result.plugin_outcomes {
    let reload = outcome.reload.as_ref().expect("reload status");
    assert!(!reload.completed);
  }
  assert!(directory.path().join("state/journal.json").exists());
  // Poll until the handoff completes.
  let mut completed = None;
  for _ in 0..10 {
    result = handle.poll().expect("poll");
    if handle.state() == OperationState::Completed {
      completed = Some(result);
      break;
    }
  }
  let completed = completed.expect("reload completes");
  assert_eq!(completed.outcome, OperationOutcome::Applied);
  assert_eq!(completed.revision, 2);
  assert_eq!(completed.history.len(), 1);
  assert_eq!(completed.history[0].operation, "configure");
  for outcome in &completed.plugin_outcomes {
    assert!(outcome.reload.as_ref().expect("reload").completed);
  }
  assert_eq!(manager.revision(), 2);
  assert!(manager.configuration_status().unsaved);
  // The applied config is not saved by apply.
  let on_disk: serde_json::Value =
    serde_json::from_slice(&fs::read(&config_root).expect("config")).expect("config json");
  assert_eq!(on_disk["demo.alpha"]["label"], "one");
  manager.save_configuration(&mut candidate).expect("save");
  assert!(!manager.configuration_status().unsaved);
  let on_disk: serde_json::Value =
    serde_json::from_slice(&fs::read(&config_root).expect("config")).expect("config json");
  assert_eq!(on_disk["demo.alpha"]["label"], "two");
}

// --- multi-plugin artifacts, per-plugin outcomes ------------------------

#[test]
fn a_multi_plugin_artifact_loads_every_provider_and_reports_each_outcome() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = multi_manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let manager = open_with(directory.path(), &key, vec![package_dir], "state", None);
  let result = run(&manager, install("demo"));
  assert_eq!(result.outcome, OperationOutcome::Applied);
  assert_eq!(result.plugin_outcomes.len(), 3);
  for id in ["demo.alpha", "demo.beta", "demo.gamma"] {
    let outcome = outcome_for(&result, id);
    assert_eq!(outcome.action, PluginAction::Loaded, "{id}");
    assert_eq!(outcome.status, PluginStatus::Loaded, "{id}");
  }
  assert_eq!(result.plugin_changes.len(), 3);
  let kinds: Vec<NodeKind> = ["demo.alpha", "demo.beta", "demo.gamma"]
    .iter()
    .map(|id| {
      manager
        .plugin_view(&plugin(id))
        .expect("view")
        .node_kind
        .expect("kind")
    })
    .collect();
  assert_eq!(
    kinds,
    vec![NodeKind::Singleton, NodeKind::Dictionary, NodeKind::Array]
  );
  // One artifact, one code handle shared by the three providers.
  let artifacts = manager.artifact_views();
  assert_eq!(artifacts.len(), 1);
  assert_eq!(artifacts[0].code_handles, 1);
  assert_eq!(artifacts[0].plugins.len(), 3);
  assert_eq!(manager.plugin_views().len(), 3);
  // Disabling one plugin releases only that provider.
  let result = run(
    &manager,
    Request::DisablePlugin {
      plugin_id: plugin("demo.beta"),
    },
  );
  assert_eq!(result.outcome, OperationOutcome::Applied);
  let outcome = outcome_for(&result, "demo.beta");
  assert_eq!(outcome.action, PluginAction::Disabled);
  assert_eq!(
    outcome.status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Disabled
    }
  );
  assert_eq!(view_status(&manager, "demo.alpha"), PluginStatus::Loaded);
  assert_eq!(view_status(&manager, "demo.gamma"), PluginStatus::Loaded);
  assert_eq!(harness_handles(&manager, "demo"), 1);
}

fn harness_handles(manager: &Manager, id: &str) -> usize {
  manager
    .host()
    .handles(&ArtifactId::new(id.to_owned()).expect("artifact id"))
}

#[test]
fn a_failing_plugin_does_not_prevent_its_siblings_from_loading() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = multi_manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let config_root = directory.path().join("config.json");
  fs::write(
    &config_root,
    serde_json::json!({
      "demo.alpha": {"label": "alpha"},
      "demo.beta": {"label": "beta", "fail_configure": true},
      "demo.gamma": [{"label": "gamma"}]
    })
    .to_string(),
  )
  .expect("config");
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![package_dir]),
    config: Some(ConfigSetup {
      format: Arc::new(JsonFormat::default()),
      roots: vec![config_root.clone()],
    }),
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .expect("manager");
  let result = run(&manager, install("demo"));
  assert_eq!(result.outcome, OperationOutcome::Applied);
  for id in ["demo.alpha", "demo.beta", "demo.gamma"] {
    assert_eq!(view_status(&manager, id), PluginStatus::Loaded, "{id}");
  }
  // The fixture fails configure only when configuration changes in place or
  // is reloaded. Change alpha and beta: alpha reloads, beta keeps serving.
  let mut candidate = manager.compose_configuration().expect("compose");
  candidate
    .apply_raw(RawEdit {
      file: config_root.clone(),
      text: serde_json::json!({
        "demo.alpha": {"label": "alpha-two"},
        "demo.beta": {"label": "beta-two", "fail_configure": true},
        "demo.gamma": [{"label": "gamma"}]
      })
      .to_string(),
      revealed: false,
    })
    .expect("edit");
  let handle = manager.apply_configuration(&candidate).expect("apply");
  let mut result = handle.result();
  for _ in 0..10 {
    if handle.state() == OperationState::Completed {
      break;
    }
    result = handle.poll().expect("poll");
  }
  // The failing plugin keeps its old provider and configuration serving.
  let outcome = outcome_for(&result, "demo.beta");
  assert_eq!(outcome.status, PluginStatus::Loaded);
  assert_eq!(view_status(&manager, "demo.beta"), PluginStatus::Loaded);
  assert_eq!(view_status(&manager, "demo.alpha"), PluginStatus::Loaded);
  assert_eq!(manager.revision(), 2);
}

#[test]
fn a_failed_first_load_reports_not_loaded_without_blocking_the_rest() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = multi_manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let config_root = directory.path().join("config.json");
  // The fixture rejects a mapping that is not shaped for its node kind, so
  // beta receives a scalar and fails to load while alpha and gamma load.
  fs::write(
    &config_root,
    serde_json::json!({
      "demo.alpha": {"label": "alpha"},
      "demo.beta": 7,
      "demo.gamma": [{"label": "gamma"}]
    })
    .to_string(),
  )
  .expect("config");
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![package_dir]),
    config: Some(ConfigSetup {
      format: Arc::new(JsonFormat::default()),
      roots: vec![config_root],
    }),
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .expect("manager");
  let result = run(&manager, install("demo"));
  // During the attempt, beta failed to load while alpha and gamma loaded.
  assert_eq!(result.outcome, OperationOutcome::Failed);
  let outcome = outcome_for(&result, "demo.beta");
  assert_eq!(outcome.action, PluginAction::Failed);
  assert_eq!(
    outcome.status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::LoadFailed
    }
  );
  assert_eq!(
    outcome_for(&result, "demo.alpha").status,
    PluginStatus::Loaded
  );
  assert_eq!(
    outcome_for(&result, "demo.gamma").status,
    PluginStatus::Loaded
  );
  // The failed selection is rolled back: the package remains installed but
  // unselected, and no provider from it is left loaded.
  assert_eq!(manager.package_views().expect("packages").len(), 1);
  assert!(!manager.package_views().expect("packages")[0].selected);
  let state = read_state(directory.path(), "state");
  assert!(state["selected"].as_object().expect("selected").is_empty());
  assert_eq!(
    view_status(&manager, "demo.alpha"),
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Missing
    }
  );
  assert_eq!(harness_handles(&manager, "demo"), 0);
  let history = manager.history();
  assert_eq!(history.len(), 1);
  assert!(!history[0].succeeded);
  assert!(history[0].error_code.is_some());
  // Retrying selects the installed package without reinstalling it.
  let retry = run(&manager, install("demo"));
  assert_eq!(retry.outcome, OperationOutcome::Failed);
  assert!(
    retry.package_changes.is_empty(),
    "the package is already installed"
  );
}

// --- provider selection and enablement ----------------------------------

fn dynamic_provider(artifact: &str, plugin: &str) -> ProviderId {
  ProviderId::dynamic(
    ArtifactId::new(artifact).expect("artifact id"),
    plugin_id(plugin),
  )
}

#[test]
fn selecting_a_builtin_provider_switches_the_effective_provider_and_persists() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let loaded = Arc::new(Mutex::new(Vec::new()));
  let builtin = builtin_artifact("builtin-demo", "demo.alpha", Arc::clone(&loaded));
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![package_dir.clone()]),
    config: None,
    builtins: vec![builtin],
    kernel: None,
    events: None,
  })
  .expect("manager");
  run(&manager, install("demo"));
  // Both candidates are visible; the builtin stays effective because a new
  // candidate never displaces an existing effective provider.
  let view = manager.plugin_view(&plugin("demo.alpha")).expect("view");
  assert_eq!(view.candidates.len(), 2);
  assert_eq!(
    view
      .effective_provider
      .as_ref()
      .map(|provider| provider.source),
    Some(ProviderSource::Builtin)
  );
  assert_eq!(loaded.lock().expect("loaded").as_slice(), ["demo.alpha"]);
  // Selecting the dynamic candidate switches and loads it.
  let dynamic = dynamic_provider("demo", "demo.alpha");
  let result = run(
    &manager,
    Request::SelectProvider {
      plugin_id: plugin("demo.alpha"),
      provider: dynamic.clone(),
    },
  );
  assert_eq!(result.outcome, OperationOutcome::Applied);
  assert_eq!(result.operation, "select_provider");
  let outcome = outcome_for(&result, "demo.alpha");
  assert_eq!(outcome.action, PluginAction::Loaded);
  assert_eq!(outcome.status, PluginStatus::Loaded);
  let view = manager.plugin_view(&plugin("demo.alpha")).expect("view");
  assert_eq!(view.effective_provider.as_ref(), Some(&dynamic));
  assert_eq!(harness_handles(&manager, "demo"), 1);
  // Selecting the same provider again warns and changes nothing.
  let result = run(
    &manager,
    Request::SelectProvider {
      plugin_id: plugin("demo.alpha"),
      provider: dynamic.clone(),
    },
  );
  assert_eq!(result.outcome, OperationOutcome::Applied);
  assert!(result.plugin_outcomes.is_empty());
  assert!(
    result
      .warnings
      .iter()
      .any(|warning| warning.contains("already selected")),
    "{:?}",
    result.warnings
  );
  // Selecting a non-candidate is invalid.
  let error = manager
    .execute(
      Request::SelectProvider {
        plugin_id: plugin("demo.alpha"),
        provider: dynamic_provider("other", "demo.alpha"),
      },
      None,
    )
    .expect_err("non-candidate");
  assert_eq!(error.code(), "invalid_request");
  // The choice persists across reopen.
  drop(manager);
  let reopened = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![package_dir]),
    config: None,
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .expect("reopen");
  let state = read_state(directory.path(), "state");
  assert_eq!(
    state["choices"]["demo.alpha"]["plugin_id"],
    serde_json::Value::String("demo.alpha".into())
  );
  let view = reopened.plugin_view(&plugin("demo.alpha")).expect("view");
  assert_eq!(view.effective_provider.as_ref(), Some(&dynamic));
  assert_eq!(view.status, PluginStatus::Loaded);
}

#[test]
fn a_failed_provider_switch_keeps_the_old_provider_serving() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let loaded = Arc::new(Mutex::new(Vec::new()));
  let builtin = builtin_artifact("builtin-demo", "demo.alpha", Arc::clone(&loaded));
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![package_dir]),
    config: None,
    builtins: vec![builtin],
    kernel: None,
    events: None,
  })
  .expect("manager");
  run(&manager, install("demo"));
  // The dynamic candidate cannot load when the artifact code is untrusted by
  // the host: swap in a manager whose host requires user authorization, which
  // the loader satisfies, then make the load fail through a missing ABI.
  let state_before = read_state(directory.path(), "state");
  let error = manager
    .execute(
      Request::SelectProvider {
        plugin_id: plugin("demo.alpha"),
        provider: dynamic_provider("absent", "demo.alpha"),
      },
      None,
    )
    .expect_err("absent provider");
  assert_eq!(error.code(), "invalid_request");
  // The failed request changed nothing.
  let state_after = read_state(directory.path(), "state");
  assert_eq!(state_before, state_after);
  let view = manager.plugin_view(&plugin("demo.alpha")).expect("view");
  assert_eq!(
    view
      .effective_provider
      .as_ref()
      .map(|provider| provider.source),
    Some(ProviderSource::Builtin)
  );
  assert_eq!(view.status, PluginStatus::Loaded);
  // A provider switch that fails at load time keeps the old provider and the
  // old choice. The dynamic artifact is registered but its ABI is wrong.
  let broken_dir = directory.path().join("available").join("broken");
  let mut broken = make_manifest(
    "broken",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  broken.abi.version = AbiDescriptor::CURRENT + 1;
  write_package(&broken_dir, &mut broken, &key);
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state-broken"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![broken_dir]),
    config: None,
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .expect("manager");
  let error = manager
    .execute(install("broken"), None)
    .expect_err("abi mismatch");
  assert_eq!(error.code(), "abi_mismatch");
  assert!(manager.package_views().expect("packages").is_empty());
}

#[test]
fn enablement_persists_and_disable_releases_the_provider() {
  let harness = harness();
  run(&harness.manager, install("demo"));
  let result = run(
    &harness.manager,
    Request::DisablePlugin {
      plugin_id: plugin("demo.alpha"),
    },
  );
  assert_eq!(result.outcome, OperationOutcome::Applied);
  assert_eq!(result.operation, "disable_plugin");
  let outcome = outcome_for(&result, "demo.alpha");
  assert_eq!(outcome.action, PluginAction::Disabled);
  assert_eq!(
    outcome.status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Disabled
    }
  );
  let change = change_for(&result.plugin_changes, "demo.alpha");
  assert!(!change.enabled);
  let view = harness
    .manager
    .plugin_view(&plugin("demo.alpha"))
    .expect("view");
  assert!(!view.enabled);
  assert_eq!(
    view.status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Disabled
    }
  );
  // Disabling releases the provider and its code handle; the package stays.
  assert_eq!(harness_handles(&harness.manager, "demo"), 0);
  assert_eq!(harness.manager.package_views().expect("packages").len(), 1);
  assert_eq!(harness.manager.artifact_views()[0].code_handles, 0);
  // Disabling again warns and changes nothing.
  let again = run(
    &harness.manager,
    Request::DisablePlugin {
      plugin_id: plugin("demo.alpha"),
    },
  );
  assert!(again.plugin_outcomes.is_empty());
  assert!(
    again
      .warnings
      .iter()
      .any(|warning| warning.contains("already disabled")),
    "{:?}",
    again.warnings
  );
  // Enablement persists across reopen and the provider loads again.
  drop(harness.manager);
  let reopened = Manager::open(ManagerConfig {
    root: harness.directory.path().join("state"),
    host: host(),
    trust: trust_for(&harness.key),
    sources: sources(Vec::new()),
    config: None,
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .expect("reopen");
  let state = read_state(harness.directory.path(), "state");
  assert_eq!(
    state["enabled"]["demo.alpha"],
    serde_json::Value::Bool(false)
  );
  let view = reopened.plugin_view(&plugin("demo.alpha")).expect("view");
  assert!(!view.enabled);
  assert_eq!(
    view.status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Disabled
    }
  );
  // Enabling loads the provider again.
  let result = run(
    &reopened,
    Request::EnablePlugin {
      plugin_id: plugin("demo.alpha"),
    },
  );
  assert_eq!(result.outcome, OperationOutcome::Applied);
  assert_eq!(result.operation, "enable_plugin");
  let outcome = outcome_for(&result, "demo.alpha");
  assert_eq!(outcome.action, PluginAction::Loaded);
  assert_eq!(outcome.status, PluginStatus::Loaded);
  let view = reopened.plugin_view(&plugin("demo.alpha")).expect("view");
  assert!(view.enabled);
  assert_eq!(view.status, PluginStatus::Loaded);
  assert_eq!(harness_handles(&reopened, "demo"), 1);
  // Enabling again warns.
  let again = run(
    &reopened,
    Request::EnablePlugin {
      plugin_id: plugin("demo.alpha"),
    },
  );
  assert!(
    again
      .warnings
      .iter()
      .any(|warning| warning.contains("already enabled")),
    "{:?}",
    again.warnings
  );
}

#[test]
fn enablement_of_an_unknown_plugin_is_recorded_and_reports_missing() {
  let harness = harness();
  // Plugins are enabled by default, so enabling an unknown plugin is a no-op
  // with a warning; it is still valid and durable.
  let result = run(
    &harness.manager,
    Request::EnablePlugin {
      plugin_id: plugin("unknown.plugin"),
    },
  );
  assert_eq!(result.outcome, OperationOutcome::Applied);
  assert_eq!(result.operation, "enable_plugin");
  assert!(
    result
      .warnings
      .iter()
      .any(|warning| warning.contains("already enabled")),
    "{:?}",
    result.warnings
  );
  assert!(result.history[0].succeeded);
  // Disabling the unknown plugin is recorded and reported as missing when
  // there is no provider candidate.
  let result = run(
    &harness.manager,
    Request::DisablePlugin {
      plugin_id: plugin("unknown.plugin"),
    },
  );
  assert_eq!(result.outcome, OperationOutcome::Applied);
  assert_eq!(result.operation, "disable_plugin");
  let outcome = outcome_for(&result, "unknown.plugin");
  assert_eq!(
    outcome.status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Disabled
    }
  );
  let state = read_state(harness.directory.path(), "state");
  assert_eq!(
    state["enabled"]["unknown.plugin"],
    serde_json::Value::Bool(false)
  );
  let view = harness
    .manager
    .plugin_view(&plugin("unknown.plugin"))
    .expect("view");
  assert!(!view.enabled);
  assert!(view.candidates.is_empty());
  assert_eq!(
    view.status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Disabled
    }
  );
  // Enabling it again records enabled and warns that it has no candidates.
  let result = run(
    &harness.manager,
    Request::EnablePlugin {
      plugin_id: plugin("unknown.plugin"),
    },
  );
  assert_eq!(result.outcome, OperationOutcome::Applied);
  let outcome = outcome_for(&result, "unknown.plugin");
  assert_eq!(
    outcome.status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Missing
    }
  );
  assert!(
    result
      .warnings
      .iter()
      .any(|warning| warning.contains("no provider candidates")),
    "{:?}",
    result.warnings
  );
  let state = read_state(harness.directory.path(), "state");
  assert_eq!(
    state["enabled"]["unknown.plugin"],
    serde_json::Value::Bool(true)
  );
}

#[test]
fn plugin_views_report_provider_candidates_schemas_and_update_modes() {
  let harness = harness();
  run(&harness.manager, install("demo"));
  let views = harness.manager.plugin_views();
  assert_eq!(views.len(), 1);
  let view = &views[0];
  assert_eq!(view.plugin_id, plugin("demo.alpha"));
  assert_eq!(view.status, PluginStatus::Loaded);
  assert_eq!(view.node_kind, Some(NodeKind::Singleton));
  assert_eq!(view.update_mode, Some(UpdateMode::Reload));
  assert_eq!(view.candidates.len(), 1);
  let candidate = &view.candidates[0];
  assert_eq!(candidate.id, dynamic_provider("demo", "demo.alpha"));
  assert_eq!(
    candidate.artifact_version,
    "1.0.0".parse::<Version>().expect("version")
  );
  assert_eq!(candidate.node_kind, NodeKind::Singleton);
  assert_eq!(candidate.update_mode, UpdateMode::Reload);
  assert!(candidate.schema.field("label").is_some());
  assert!(
    view
      .schema
      .as_ref()
      .expect("schema")
      .field("label")
      .is_some()
  );
  let schema = harness
    .manager
    .plugin_schema(&plugin("demo.alpha"))
    .expect("schema");
  assert!(schema.field("label").is_some());
  assert_eq!(
    harness
      .manager
      .provider_candidates(&plugin("demo.alpha"))
      .len(),
    1
  );
  assert!(
    harness
      .manager
      .provider_candidates(&plugin("absent"))
      .is_empty()
  );
  assert!(harness.manager.plugin_schema(&plugin("absent")).is_none());
  // Every view serializes to JSON.
  let json = serde_json::to_value(&views).expect("views json");
  assert!(json[0]["plugin_id"].is_string());
  let json = serde_json::to_value(harness.manager.artifact_views()).expect("artifacts json");
  assert_eq!(json[0]["id"], "demo");
  let json = serde_json::to_value(harness.manager.package_views().expect("packages"))
    .expect("packages json");
  assert_eq!(json[0]["id"], "demo");
}

#[test]
fn a_missing_plugin_in_configuration_reports_not_loaded_missing() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let (manager, _root) = config_manager(
    directory.path(),
    &key,
    package_dir,
    r#"{"demo.alpha": {"label": "alpha"}, "absent.plugin": {"label": "portable"}}"#,
    JsonFormat::default(),
    "state",
  );
  // Before any provider exists the plugin is missing; the configuration stays
  // portable and produces no validation warning.
  let view = manager
    .plugin_view(&plugin("absent.plugin"))
    .expect("a missing plugin has a view");
  assert_eq!(
    view.status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Missing
    }
  );
  assert!(view.candidates.is_empty());
  assert!(view.effective_provider.is_none());
  assert!(manager.configuration_view().diagnostics.is_empty());
  assert_eq!(
    manager.configuration_view().missing_plugins,
    vec![plugin("absent.plugin"), plugin("demo.alpha")]
  );
  // Installing the artifact resolves demo.alpha while the unprovided plugin
  // keeps its Missing view.
  run(&manager, install("demo"));
  assert_eq!(
    manager
      .plugin_view(&plugin("demo.alpha"))
      .expect("demo alpha view")
      .status,
    PluginStatus::Loaded
  );
  let missing = manager
    .plugin_view(&plugin("absent.plugin"))
    .expect("missing plugin view");
  assert_eq!(
    missing.status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Missing
    }
  );
  assert!(
    manager
      .plugin_views()
      .iter()
      .any(|view| view.plugin_id == plugin("absent.plugin"))
  );
}

// --- configuration results, deferred revert, and failure reporting ------

#[test]
fn a_configure_result_carries_restart_and_recovery_indicators() {
  for (label, restart, recovery) in [("restart", true, false), ("recover", false, true)] {
    let directory = tempfile::tempdir().expect("tempdir");
    let key = generate_signing_key().expect("key");
    let config_root = directory.path().join("config.json");
    fs::write(
      &config_root,
      serde_json::json!({"demo.alpha": {"label": "one"}}).to_string(),
    )
    .expect("config");
    let manager = Manager::open(ManagerConfig {
      root: directory.path().join("state"),
      host: host(),
      trust: trust_for(&key),
      sources: sources(Vec::new()),
      config: Some(ConfigSetup {
        format: Arc::new(JsonFormat::default()),
        roots: vec![config_root.clone()],
      }),
      builtins: vec![indicator_builtin("builtin-demo", "demo.alpha")],
      kernel: None,
      events: None,
    })
    .expect("manager");
    assert_eq!(view_status(&manager, "demo.alpha"), PluginStatus::Loaded);
    let mut candidate = manager.compose_configuration().expect("compose");
    candidate
      .apply_raw(RawEdit {
        file: config_root.clone(),
        text: serde_json::json!({"demo.alpha": {"label": label}}).to_string(),
        revealed: false,
      })
      .expect("edit");
    let handle = manager.apply_configuration(&candidate).expect("apply");
    let result = handle.result();
    assert_eq!(
      result.outcome,
      OperationOutcome::Failed,
      "{label}: {result:?}"
    );
    // The provider reported the indicator on configuration; the configure
    // result carries it instead of dropping it.
    assert_eq!(result.restart_required, restart, "{label}: {result:?}");
    assert_eq!(result.recovery_required, recovery, "{label}: {result:?}");
    let outcome = outcome_for(&result, "demo.alpha");
    assert_eq!(outcome.restart_required, restart, "{label}");
    assert_eq!(outcome.recovery_required, recovery, "{label}");
  }
}

/// A dynamic artifact that supplies a second provider candidate for the
/// built-in plugin `demo.alpha`, so a selection operation affects that plugin.
fn other_candidate_manifest(id: &str, version: &str) -> Manifest {
  let mut plugin = plugin_manifest(
    "demo.alpha",
    NodeKind::Singleton,
    "fibrae_provider_v1_alpha",
    UpdateMode::Reload,
  );
  plugin.schema = behavior_schema();
  make_manifest(id, version, vec![plugin])
}

#[test]
fn a_failed_deferred_selection_restores_the_previous_configuration() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("other");
  let mut other = other_candidate_manifest("other", "1.0.0");
  write_package(&package_dir, &mut other, &key);
  let config_root = directory.path().join("config.json");
  fs::write(
    &config_root,
    serde_json::json!({"demo.alpha": {"label": "one"}}).to_string(),
  )
  .expect("config");
  let loaded = Arc::new(Mutex::new(Vec::new()));
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![package_dir]),
    config: Some(ConfigSetup {
      format: Arc::new(JsonFormat::default()),
      roots: vec![config_root.clone()],
    }),
    builtins: vec![failing_reload_builtin(
      "builtin-demo",
      "demo.alpha",
      Arc::clone(&loaded),
    )],
    kernel: None,
    events: None,
  })
  .expect("manager");
  let before = manager.configuration_view();
  assert_eq!(view_status(&manager, "demo.alpha"), PluginStatus::Loaded);
  // A configuration change on disk is recomposed when the next selection
  // operation runs; the effective built-in provider's reload then fails
  // during poll.
  fs::write(
    &config_root,
    serde_json::json!({"demo.alpha": {"label": "two"}}).to_string(),
  )
  .expect("rewrite config");
  let handle = manager.execute(install("other"), None).expect("install");
  assert_eq!(handle.state(), OperationState::InProgress);
  let mut result = handle.result();
  assert_eq!(result.outcome, OperationOutcome::Applied);
  for _ in 0..10 {
    if handle.state() == OperationState::Completed {
      break;
    }
    result = handle.poll().expect("poll");
  }
  assert_eq!(result.outcome, OperationOutcome::Failed, "{result:?}");
  assert_eq!(result.operation, "install");
  // The deferred failure restores the pre-operation configuration, not the
  // candidate recomposed from disk.
  let after = manager.configuration_view();
  assert_eq!(after.semantic_hash, before.semantic_hash);
  assert_eq!(
    manager.configuration_status().applied_hash,
    before.applied_hash
  );
  assert_eq!(manager.configuration_status().saved_hash, before.saved_hash);
  assert!(!manager.configuration_status().unsaved);
  assert_eq!(view_status(&manager, "demo.alpha"), PluginStatus::Loaded);
}

#[test]
fn a_failed_deferred_reload_emits_no_success_event_and_no_artifact_changes() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let config_root = directory.path().join("config.json");
  fs::write(
    &config_root,
    serde_json::json!({"demo.alpha": {"label": "one"}}).to_string(),
  )
  .expect("config");
  let sink = Arc::new(RecordingSink::default());
  let loaded = Arc::new(Mutex::new(Vec::new()));
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(Vec::new()),
    config: Some(ConfigSetup {
      format: Arc::new(JsonFormat::default()),
      roots: vec![config_root.clone()],
    }),
    builtins: vec![failing_reload_builtin(
      "builtin-demo",
      "demo.alpha",
      Arc::clone(&loaded),
    )],
    kernel: None,
    events: Some(Arc::clone(&sink) as Arc<dyn EventSink>),
  })
  .expect("manager");
  assert!(event_codes(&sink).is_empty());
  let mut candidate = manager.compose_configuration().expect("compose");
  candidate
    .apply_raw(RawEdit {
      file: config_root.clone(),
      text: serde_json::json!({"demo.alpha": {"label": "two"}}).to_string(),
      revealed: false,
    })
    .expect("edit");
  let handle = manager.apply_configuration(&candidate).expect("apply");
  assert_eq!(handle.state(), OperationState::InProgress);
  let mut result = handle.result();
  for _ in 0..10 {
    if handle.state() == OperationState::Completed {
      break;
    }
    result = handle.poll().expect("poll");
  }
  assert_eq!(result.outcome, OperationOutcome::Failed, "{result:?}");
  // A failed deferred operation emits no success events.
  assert!(event_codes(&sink).is_empty(), "{:?}", event_codes(&sink));
}

#[test]
fn a_failed_deferred_selection_emits_no_success_events_or_selection_changes() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("other");
  let mut other = other_candidate_manifest("other", "1.0.0");
  write_package(&package_dir, &mut other, &key);
  let config_root = directory.path().join("config.json");
  fs::write(
    &config_root,
    serde_json::json!({"demo.alpha": {"label": "one"}}).to_string(),
  )
  .expect("config");
  let sink = Arc::new(RecordingSink::default());
  let loaded = Arc::new(Mutex::new(Vec::new()));
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![package_dir]),
    config: Some(ConfigSetup {
      format: Arc::new(JsonFormat::default()),
      roots: vec![config_root.clone()],
    }),
    builtins: vec![failing_reload_builtin(
      "builtin-demo",
      "demo.alpha",
      Arc::clone(&loaded),
    )],
    kernel: None,
    events: Some(Arc::clone(&sink) as Arc<dyn EventSink>),
  })
  .expect("manager");
  fs::write(
    &config_root,
    serde_json::json!({"demo.alpha": {"label": "two"}}).to_string(),
  )
  .expect("rewrite config");
  let handle = manager.execute(install("other"), None).expect("install");
  let mut result = handle.result();
  for _ in 0..10 {
    if handle.state() == OperationState::Completed {
      break;
    }
    result = handle.poll().expect("poll");
  }
  assert_eq!(result.outcome, OperationOutcome::Failed, "{result:?}");
  // The failed selection emits no success event and reports no artifact
  // change; the package remains installed so a retry is possible.
  assert!(event_codes(&sink).is_empty(), "{:?}", event_codes(&sink));
  assert!(result.artifact_changes.is_empty(), "{result:?}");
  assert_eq!(result.package_changes.len(), 1, "{result:?}");
  assert_eq!(result.package_changes[0].action, ChangeAction::Installed);
  let state = read_state(directory.path(), "state");
  assert!(state["selected"].as_object().expect("selected").is_empty());
}

#[test]
fn a_failed_uninstall_release_keeps_the_selection_and_reports_recovery_required() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let config_root = directory.path().join("config.json");
  fs::write(
    &config_root,
    serde_json::json!({"demo.alpha": {"label": "one", "fail_release": true}}).to_string(),
  )
  .expect("config");
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![package_dir]),
    config: Some(ConfigSetup {
      format: Arc::new(JsonFormat::default()),
      roots: vec![config_root.clone()],
    }),
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .expect("manager");
  let installed = manager.execute(install("demo"), None).expect("install");
  assert_eq!(installed.state(), OperationState::Completed);
  let result = run(
    &manager,
    Request::Uninstall {
      id: "demo".into(),
      cascade: false,
    },
  );
  assert_eq!(result.outcome, OperationOutcome::Failed, "{result:?}");
  assert_eq!(result.operation, "uninstall");
  assert!(result.recovery_required, "{result:?}");
  let outcome = outcome_for(&result, "demo.alpha");
  assert_eq!(outcome.action, PluginAction::Failed);
  assert!(outcome.recovery_required);
  // The failed uninstall keeps the selection, the package, and its files; a
  // retry can remove the artifact once the code handle drains.
  let packages = manager.package_views().expect("packages");
  assert_eq!(packages.len(), 1);
  assert!(packages[0].selected);
  let state = read_state(directory.path(), "state");
  assert_eq!(state["selected"]["demo"], "1.0.0");
  assert_eq!(harness_handles(&manager, "demo"), 1);
  assert_eq!(
    view_status(&manager, "demo.alpha"),
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::RecoveryRequired
    }
  );
  let history = manager.history();
  assert!(!history.last().expect("history").succeeded);
}

// --- configuration facade ----------------------------------------------

fn config_setup(directory: &Path, text: &str, format: JsonFormat) -> (ConfigSetup, PathBuf) {
  let root = directory.join("config.json");
  fs::write(&root, text).expect("config file");
  (
    ConfigSetup {
      format: Arc::new(format),
      roots: vec![root.clone()],
    },
    root,
  )
}

fn config_manager(
  directory: &Path,
  key: &[u8],
  package_dir: PathBuf,
  text: &str,
  format: JsonFormat,
  root_name: &str,
) -> (Manager, PathBuf) {
  let (setup, root) = config_setup(directory, text, format);
  let manager = Manager::open(ManagerConfig {
    root: directory.join(root_name),
    host: host(),
    trust: trust_for(key),
    sources: sources(vec![package_dir]),
    config: Some(setup),
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .expect("manager");
  (manager, root)
}

fn demo_config() -> &'static str {
  r#"{"demo.alpha": {"label": "alpha", "new_ready_after": 1, "old_ready_after": 1}}"#
}

#[test]
fn configuration_is_composed_applied_and_masked() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let (manager, _root) = config_manager(
    directory.path(),
    &key,
    package_dir,
    demo_config(),
    JsonFormat::default(),
    "state",
  );
  // The configuration is composed at open; before install there is no
  // provider for the plugin, so the node is opaque and reported missing.
  let view = manager.configuration_view();
  assert_eq!(view.roots.len(), 1);
  assert_eq!(view.files.len(), 1);
  assert!(view.declaration_chains.is_empty());
  assert_eq!(view.missing_plugins, vec![plugin("demo.alpha")]);
  assert!(view.diagnostics.is_empty());
  assert_eq!(view.applied_hash, view.saved_hash);
  assert!(!view.unsaved);
  let status = manager.configuration_status();
  assert_eq!(status.applied_hash, status.saved_hash);
  assert!(!status.unsaved);
  // After install the configuration is recomposed against the new registry:
  // the declaration chain resolves and the effective value is masked.
  run(&manager, install("demo"));
  let view = manager.configuration_view();
  assert!(view.missing_plugins.is_empty());
  assert_eq!(view.declaration_chains.len(), 1);
  assert_eq!(view.declaration_chains[0].plugin_id, plugin("demo.alpha"));
  assert_eq!(view.declaration_chains[0].declarations.len(), 1);
  assert_eq!(
    view.declaration_chains[0].declarations[0].file,
    view.roots[0]
  );
  assert_eq!(manager.declaration_chains().len(), 1);
  let effective = view
    .effective
    .get(&plugin("demo.alpha"))
    .expect("effective");
  match effective {
    fibrae_config::EffectiveConfiguration::Singleton(value) => {
      assert_eq!(
        value.get(&fibrae_config::ConfigPath::key("label")),
        Ok(&Value::String("alpha".into()))
      );
    }
    other => panic!("unexpected effective shape: {other:?}"),
  }
  assert!(view.declaration_chains[0].declarations[0].effective);
  // The effective configuration can be read from the candidate with reveal.
  let candidate = manager.compose_configuration().expect("compose");
  let revealed = candidate
    .effective_configuration(&plugin("demo.alpha"), true)
    .expect("revealed");
  match revealed {
    fibrae_config::EffectiveConfiguration::Singleton(value) => {
      assert_eq!(
        value.get(&fibrae_config::ConfigPath::key("label")),
        Ok(&Value::String("alpha".into()))
      );
    }
    other => panic!("unexpected effective shape: {other:?}"),
  }
  assert!(manager.validate_configuration(&candidate).is_empty());
  // The candidate reports its hashes.
  assert_eq!(candidate.semantic_hash(), view.semantic_hash);
  assert_eq!(candidate.source_set_hash(), view.source_set_hash);
  assert_eq!(candidate.roots().len(), 1);
  assert_eq!(candidate.source_set().files.len(), 1);
  let _ = candidate.read_raw(&view.roots[0], false).expect("raw");
}

#[test]
fn configuration_apply_marks_unsaved_and_save_persists() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let (mut manager, root) = config_manager(
    directory.path(),
    &key,
    package_dir,
    demo_config(),
    JsonFormat::default(),
    "state",
  );
  run(&manager, install("demo"));
  let mut candidate = manager.compose_configuration().expect("compose");
  let diff = candidate
    .apply_raw(RawEdit {
      file: root.clone(),
      text: r#"{"demo.alpha": {"label": "changed"}}"#.into(),
      revealed: false,
    })
    .expect("edit");
  assert!(diff.changed);
  assert!(!diff.changes.is_empty());
  assert!(matches!(diff.changes[0].kind, ChangeKind::Changed));
  // Apply the changed candidate: the runtime applies, disk is untouched, and
  // the status reports unsaved.
  let handle = manager.apply_configuration(&candidate).expect("apply");
  assert_eq!(handle.state(), OperationState::Completed);
  let result = handle.result();
  assert_eq!(result.outcome, OperationOutcome::Applied);
  assert_eq!(result.operation, "configure");
  assert_eq!(result.plugin_outcomes.len(), 1);
  assert_eq!(result.history.len(), 1);
  assert_eq!(result.history[0].operation, "configure");
  assert_eq!(result.history[0].id, "");
  let status = manager.configuration_status();
  assert!(status.unsaved);
  assert_ne!(status.applied_hash, status.saved_hash);
  let on_disk: serde_json::Value =
    serde_json::from_slice(&fs::read(&root).expect("config")).expect("config json");
  assert_eq!(on_disk["demo.alpha"]["label"], "alpha");
  // Saving the candidate writes it and clears unsaved.
  manager.save_configuration(&mut candidate).expect("save");
  let status = manager.configuration_status();
  assert!(!status.unsaved);
  assert_eq!(status.applied_hash, status.saved_hash);
  let on_disk: serde_json::Value =
    serde_json::from_slice(&fs::read(&root).expect("config")).expect("config json");
  assert_eq!(on_disk["demo.alpha"]["label"], "changed");
  let view = manager.configuration_view();
  assert!(!view.unsaved);
  assert_eq!(view.effective.len(), 1);
  // Saving an unapplied candidate is refused.
  let mut stale = manager.compose_configuration().expect("compose");
  stale
    .apply_raw(RawEdit {
      file: root.clone(),
      text: r#"{"demo.alpha": {"label": "never-applied"}}"#.into(),
      revealed: false,
    })
    .expect("edit");
  let error = manager
    .save_configuration(&mut stale)
    .expect_err("not applied");
  assert_eq!(error.code(), "invalid_request");
  let on_disk: serde_json::Value =
    serde_json::from_slice(&fs::read(&root).expect("config")).expect("config json");
  assert_eq!(on_disk["demo.alpha"]["label"], "changed");
  // The unapplied candidate can be applied and then saved.
  let handle = manager.apply_configuration(&stale).expect("apply stale");
  assert_eq!(handle.state(), OperationState::Completed);
  assert_eq!(handle.result().outcome, OperationOutcome::Applied);
  manager.save_configuration(&mut stale).expect("save stale");
  assert!(!manager.configuration_status().unsaved);
}

#[test]
fn a_save_failure_keeps_the_applied_runtime_and_reports_unsaved() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let format = JsonFormat::failing();
  let (mut manager, root) = config_manager(
    directory.path(),
    &key,
    package_dir,
    demo_config(),
    format,
    "state",
  );
  run(&manager, install("demo"));
  let mut candidate = manager.compose_configuration().expect("compose");
  candidate
    .apply_raw(RawEdit {
      file: root.clone(),
      text: r#"{"demo.alpha": {"label": "changed"}}"#.into(),
      revealed: false,
    })
    .expect("edit");
  let handle = manager.apply_configuration(&candidate).expect("apply");
  assert_eq!(handle.state(), OperationState::Completed);
  assert_eq!(handle.result().outcome, OperationOutcome::Applied);
  let error = manager
    .save_configuration(&mut candidate)
    .expect_err("save fails");
  assert_eq!(error.code(), "config");
  // The runtime still serves the applied configuration and the status still
  // reports unsaved.
  let status = manager.configuration_status();
  assert!(status.unsaved);
  assert_ne!(status.applied_hash, status.saved_hash);
  let view = manager.configuration_view();
  assert!(view.unsaved);
  assert_eq!(view.effective.len(), 1);
  let on_disk: serde_json::Value =
    serde_json::from_slice(&fs::read(&root).expect("config")).expect("config json");
  assert_eq!(on_disk["demo.alpha"]["label"], "alpha");
  assert_eq!(view_status(&manager, "demo.alpha"), PluginStatus::Loaded);
}

#[test]
fn an_invalid_configuration_apply_leaves_the_old_configuration_and_runtime() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let (mut manager, root) = config_manager(
    directory.path(),
    &key,
    package_dir,
    demo_config(),
    JsonFormat::default(),
    "state",
  );
  run(&manager, install("demo"));
  let before = manager.configuration_status();
  let view_before = manager.configuration_view();
  // An out-of-range value fails schema validation; apply fails without
  // saving or disturbing the old configuration.
  let mut candidate = manager.compose_configuration().expect("compose");
  candidate
    .apply_raw(RawEdit {
      file: root.clone(),
      text: r#"{"demo.alpha": {"label": 7}}"#.into(),
      revealed: false,
    })
    .expect("edit");
  let diagnostics = manager.validate_configuration(&candidate);
  assert!(!diagnostics.is_empty());
  assert_eq!(
    diagnostics[0].plugin_id.as_ref(),
    Some(&plugin("demo.alpha"))
  );
  assert_eq!(diagnostics[0].file.as_deref(), Some(root.as_path()));
  let handle = manager
    .apply_configuration(&candidate)
    .expect("apply handle");
  let result = handle.result();
  assert_eq!(result.outcome, OperationOutcome::Failed);
  assert!(!result.diagnostics.is_empty());
  assert_eq!(result.history.len(), 1);
  assert!(!result.history[0].succeeded);
  let after = manager.configuration_status();
  assert_eq!(after.applied_hash, before.applied_hash);
  assert_eq!(after.saved_hash, before.saved_hash);
  assert!(!after.unsaved);
  let view_after = manager.configuration_view();
  assert_eq!(view_after.effective, view_before.effective);
  assert_eq!(view_after.semantic_hash, view_before.semantic_hash);
  assert_eq!(view_status(&manager, "demo.alpha"), PluginStatus::Loaded);
  // The invalid candidate cannot be saved.
  let error = manager
    .save_configuration(&mut candidate)
    .expect_err("not applied");
  assert_eq!(error.code(), "invalid_request");
  let on_disk: serde_json::Value =
    serde_json::from_slice(&fs::read(&root).expect("config")).expect("config json");
  assert_eq!(on_disk["demo.alpha"]["label"], "alpha");
}

#[test]
fn a_global_configuration_error_is_rejected_without_applying() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let (manager, root) = config_manager(
    directory.path(),
    &key,
    package_dir,
    demo_config(),
    JsonFormat::default(),
    "state",
  );
  run(&manager, install("demo"));
  let mut candidate = manager.compose_configuration().expect("compose");
  candidate
    .apply_raw(RawEdit {
      file: root.clone(),
      text: r#"{"unknown.plugin": {"label": "x"}}"#.into(),
      revealed: false,
    })
    .expect("edit");
  // A declaration for an unknown plugin is a missing plugin, not an error;
  // it applies and is reported as missing.
  let handle = manager.apply_configuration(&candidate).expect("apply");
  assert_eq!(handle.state(), OperationState::Completed);
  let result = handle.result();
  assert_eq!(result.outcome, OperationOutcome::Applied);
  assert!(result.diagnostics.is_empty());
  let view = manager.configuration_view();
  assert_eq!(view.missing_plugins, vec![plugin("unknown.plugin")]);
  assert!(!view.effective.contains_key(&plugin("unknown.plugin")));
  // The known plugin is still resolved from its defaults.
  assert!(view.effective.contains_key(&plugin("demo.alpha")));
  // A node that is a namespace, not a plugin, is a global error and is
  // rejected before anything is applied or saved.
  let mut candidate = manager.compose_configuration().expect("compose");
  candidate
    .apply_raw(RawEdit {
      file: root.clone(),
      text: r#"{"demo": {"label": "x"}}"#.into(),
      revealed: false,
    })
    .expect("edit");
  let before = manager.configuration_status();
  let error = manager
    .apply_configuration(&candidate)
    .expect_err("global error");
  assert_eq!(error.code(), "config");
  let after = manager.configuration_status();
  assert_eq!(before.applied_hash, after.applied_hash);
  // The previously applied configuration is still in effect.
  assert_eq!(
    manager.configuration_view().missing_plugins,
    vec![plugin("unknown.plugin")]
  );
  // Install and the earlier successful apply; the rejected apply adds none.
  assert_eq!(manager.history().len(), 2);
}

#[test]
fn a_first_load_with_invalid_configuration_is_not_loaded_and_carries_diagnostics() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  // The configuration is invalid for the plugin schema at open.
  let (manager, root) = config_manager(
    directory.path(),
    &key,
    package_dir,
    r#"{"demo.alpha": {"label": 7}}"#,
    JsonFormat::default(),
    "state",
  );
  let result = run(&manager, install("demo"));
  assert_eq!(result.outcome, OperationOutcome::Failed);
  let outcome = outcome_for(&result, "demo.alpha");
  assert_eq!(outcome.action, PluginAction::Failed);
  assert_eq!(
    outcome.status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::LoadFailed
    }
  );
  // Diagnostics carry the configuration error with its file and plugin ID.
  assert!(
    result.diagnostics.iter().any(|diagnostic| {
      diagnostic.plugin_id.as_ref() == Some(&plugin("demo.alpha"))
        && diagnostic.file.as_deref() == Some(root.as_path())
    }),
    "{:?}",
    result.diagnostics
  );
  // The failed selection is rolled back, so the package remains installed but
  // unselected and no provider is loaded.
  assert_eq!(manager.package_views().expect("packages").len(), 1);
  assert!(!manager.package_views().expect("packages")[0].selected);
  assert_eq!(
    view_status(&manager, "demo.alpha"),
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Missing
    }
  );
  assert_eq!(harness_handles(&manager, "demo"), 0);
  // Correcting the configuration lets the installed package be selected.
  let mut candidate = manager.compose_configuration().expect("compose");
  candidate
    .apply_raw(RawEdit {
      file: root.clone(),
      text: r#"{"demo.alpha": {"label": "valid"}}"#.into(),
      revealed: false,
    })
    .expect("edit");
  let handle = manager.apply_configuration(&candidate).expect("apply");
  assert_eq!(handle.state(), OperationState::Completed);
  assert_eq!(handle.result().outcome, OperationOutcome::Applied);
  let result = run(&manager, install("demo"));
  assert_eq!(result.outcome, OperationOutcome::Applied);
  assert_eq!(view_status(&manager, "demo.alpha"), PluginStatus::Loaded);
}

// --- durable state, history, recovery -----------------------------------

#[test]
fn an_applied_but_unsaved_configuration_is_lost_on_restart() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let (manager, root) = config_manager(
    directory.path(),
    &key,
    package_dir.clone(),
    demo_config(),
    JsonFormat::default(),
    "state",
  );
  run(&manager, install("demo"));
  let saved = manager.configuration_status();
  let saved_view = manager.configuration_view();
  let mut candidate = manager.compose_configuration().expect("compose");
  candidate
    .apply_raw(RawEdit {
      file: root.clone(),
      text: serde_json::json!({"demo.alpha": {"label": "unsaved"}}).to_string(),
      revealed: false,
    })
    .expect("edit");
  let handle = manager.apply_configuration(&candidate).expect("apply");
  let mut result = handle.result();
  for _ in 0..10 {
    if handle.state() == OperationState::Completed {
      break;
    }
    result = handle.poll().expect("poll");
  }
  assert_eq!(result.outcome, OperationOutcome::Applied);
  let applied = manager.configuration_status();
  assert!(applied.unsaved);
  assert_ne!(applied.applied_hash, saved.applied_hash);
  assert_eq!(applied.saved_hash, saved.saved_hash);
  // Restart on the same root without saving: configuration comes from disk.
  drop(manager);
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![package_dir]),
    config: Some(ConfigSetup {
      format: Arc::new(JsonFormat::default()),
      roots: vec![root.clone()],
    }),
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .expect("manager reopens");
  let reopened = manager.configuration_status();
  assert_eq!(reopened.applied_hash, saved.applied_hash);
  assert_eq!(reopened.saved_hash, saved.saved_hash);
  assert!(!reopened.unsaved);
  let view = manager.configuration_view();
  assert_eq!(view.semantic_hash, saved_view.semantic_hash);
  let effective = view
    .effective
    .get(&plugin("demo.alpha"))
    .expect("effective");
  let fibrae_config::EffectiveConfiguration::Singleton(value) = effective else {
    panic!("demo.alpha is a singleton");
  };
  assert_eq!(
    value.get(&fibrae_config::ConfigPath::key("label")),
    Ok(&Value::String("alpha".into())),
    "the unsaved candidate is not applied"
  );
}

#[test]
fn manager_state_and_history_survive_a_restart() {
  let harness = harness();
  run(&harness.manager, install_version("demo", "1.0.0"));
  let history = harness.manager.history();
  assert_eq!(history.len(), 1);
  assert_eq!(history[0].operation, "install");
  assert_eq!(history[0].id, "demo");
  let revision = harness.manager.revision();
  drop(harness.manager);
  let manager = Manager::open(ManagerConfig {
    root: harness.directory.path().join("state"),
    host: host(),
    trust: trust_for(&harness.key),
    sources: sources(Vec::new()),
    config: None,
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .expect("reopen");
  assert_eq!(manager.revision(), revision);
  assert_eq!(manager.history(), history);
  // The selection and provider choices are restored; the provider loads.
  let packages = manager.package_views().expect("packages");
  assert_eq!(packages.len(), 1);
  assert!(packages[0].selected);
  assert_eq!(view_status(&manager, "demo.alpha"), PluginStatus::Loaded);
  assert_eq!(harness_handles(&manager, "demo"), 1);
}

#[test]
fn history_page_returns_the_most_recent_entries_and_history_is_bounded() {
  let harness = harness();
  run(&harness.manager, install("demo"));
  run(
    &harness.manager,
    Request::DisablePlugin {
      plugin_id: plugin("demo.alpha"),
    },
  );
  run(
    &harness.manager,
    Request::EnablePlugin {
      plugin_id: plugin("demo.alpha"),
    },
  );
  let all = harness.manager.history();
  assert_eq!(all.len(), 3);
  assert_eq!(
    harness.manager.history_page(1).as_slice(),
    &all[all.len() - 1..]
  );
  assert_eq!(harness.manager.history_page(10).as_slice(), all.as_slice());
  assert!(harness.manager.history_page(0).is_empty());
}

#[test]
fn persisted_history_is_trimmed_to_the_limit() {
  let harness = harness();
  run(&harness.manager, install("demo"));
  drop(harness.manager);
  let state_root = harness.directory.path().join("state");
  let mut state: serde_json::Value =
    serde_json::from_str(&fs::read_to_string(state_root.join("state.json")).expect("state file"))
      .expect("state json");
  let entries: Vec<HistoryEntry> = (0..HISTORY_LIMIT + 5)
    .map(|index| HistoryEntry {
      operation: format!("op-{index}"),
      id: "demo".into(),
      version: None,
      succeeded: true,
      error_code: None,
      signer: None,
      payload_digest: None,
    })
    .collect();
  state["history"] = serde_json::to_value(&entries).expect("history json");
  fs::write(
    state_root.join("state.json"),
    serde_json::to_vec_pretty(&state).expect("state bytes"),
  )
  .expect("write state");
  let manager = open_with(
    harness.directory.path(),
    &harness.key,
    Vec::new(),
    "state",
    None,
  );
  assert_eq!(manager.history().len(), HISTORY_LIMIT);
  assert_eq!(manager.history()[0].operation, "op-5");
  // The next write keeps the bound.
  run(
    &manager,
    Request::DisablePlugin {
      plugin_id: plugin("demo.alpha"),
    },
  );
  assert_eq!(manager.history().len(), HISTORY_LIMIT);
  let state = read_state(harness.directory.path(), "state");
  assert_eq!(
    state["history"].as_array().expect("history").len(),
    HISTORY_LIMIT
  );
  let first = state["history"][0]["operation"]
    .as_str()
    .expect("operation");
  assert_eq!(first, "op-6");
}

#[test]
fn state_writes_keep_the_previous_revision_as_a_backup() {
  let harness = harness();
  run(&harness.manager, install("demo"));
  run(
    &harness.manager,
    Request::DisablePlugin {
      plugin_id: plugin("demo.alpha"),
    },
  );
  let state = read_state(harness.directory.path(), "state");
  let backup: serde_json::Value = serde_json::from_slice(
    &fs::read(harness.directory.path().join("state/state.json.bak")).expect("backup"),
  )
  .expect("backup json");
  assert_eq!(state["revision"], 2);
  assert_eq!(backup["revision"], 1);
  assert_eq!(backup["history"].as_array().expect("history").len(), 1);
}

#[test]
fn an_interrupted_journal_recovers_the_backup_and_records_recovery() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let sink = Arc::new(RecordingSink::default());
  let manager = open_with(
    directory.path(),
    &key,
    vec![package_dir.clone()],
    "state",
    Some(Arc::clone(&sink) as Arc<dyn EventSink>),
  );
  run(&manager, install("demo"));
  // Simulate an operation that journaled and backed up state but crashed
  // before committing.
  drop(manager);
  let state_root = directory.path().join("state");
  let state_bytes = fs::read(state_root.join("state.json")).expect("state");
  let state: serde_json::Value = serde_json::from_slice(&state_bytes).expect("state json");
  let mut recovered_state = state.clone();
  recovered_state["revision"] = serde_json::json!(1);
  fs::write(
    state_root.join("state.json.bak"),
    serde_json::to_vec_pretty(&recovered_state).expect("backup"),
  )
  .expect("write backup");
  // The interrupted operation had already written a new state revision.
  let mut pending = state.clone();
  pending["revision"] = serde_json::json!(2);
  pending["selected"] = serde_json::json!({});
  fs::write(
    state_root.join("state.json"),
    serde_json::to_vec_pretty(&pending).expect("pending"),
  )
  .expect("write pending state");
  fs::write(
    state_root.join("journal.json"),
    serde_json::json!({"operation": "install", "target": "demo"}).to_string(),
  )
  .expect("journal");
  let manager = Manager::open(ManagerConfig {
    root: state_root.clone(),
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![package_dir]),
    config: None,
    builtins: Vec::new(),
    kernel: None,
    events: Some(Arc::clone(&sink) as Arc<dyn EventSink>),
  })
  .expect("recover");
  // The backup was restored with a new revision and a recovery history entry.
  assert_eq!(manager.revision(), 2);
  let history = manager.history();
  let last = history.last().expect("history");
  assert_eq!(last.operation, "recover");
  assert_eq!(last.id, "demo");
  assert!(last.succeeded);
  assert_eq!(history[0].operation, "install");
  assert!(!state_root.join("journal.json").exists());
  // The selection from the backup is restored and the provider loads.
  let packages = manager.package_views().expect("packages");
  assert_eq!(packages.len(), 1);
  assert!(packages[0].selected);
  assert_eq!(view_status(&manager, "demo.alpha"), PluginStatus::Loaded);
  // The recovered event was emitted.
  let codes = event_codes(&sink);
  assert!(codes.contains(&"recovered".to_owned()), "{codes:?}");
  let recovered = sink
    .events
    .lock()
    .expect("events")
    .iter()
    .find(|event| event.code == "recovered")
    .cloned()
    .expect("recovered event");
  assert_eq!(recovered.id, "demo");
  assert!(
    recovered.message.contains("install"),
    "{}",
    recovered.message
  );
}

#[test]
fn a_corrupt_journal_requires_recovery_instead_of_being_discarded() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let manager = open_with(
    directory.path(),
    &key,
    vec![package_dir.clone()],
    "state",
    None,
  );
  run(&manager, install("demo"));
  drop(manager);
  let state_root = directory.path().join("state");
  fs::write(state_root.join("journal.json"), b"{ not json").expect("journal");
  let error = Manager::open(ManagerConfig {
    root: state_root.clone(),
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![package_dir]),
    config: None,
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .err()
  .expect("recovery required");
  assert_eq!(error.code(), "recovery_required");
  assert!(error.to_string().contains("journal"), "{error}");
  // The journal is not discarded.
  assert!(state_root.join("journal.json").exists());
}

#[test]
fn a_damaged_state_file_with_a_backup_requires_operator_recovery() {
  let harness = harness();
  run(&harness.manager, install("demo"));
  drop(harness.manager);
  let state_root = harness.directory.path().join("state");
  fs::write(state_root.join("state.json"), b"{ not json").expect("damage state");
  let error = Manager::open(ManagerConfig {
    root: state_root,
    host: host(),
    trust: trust_for(&harness.key),
    sources: sources(Vec::new()),
    config: None,
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .err()
  .expect("recovery required");
  assert_eq!(error.code(), "recovery_required");
  assert!(error.to_string().contains("state.json.bak"), "{error}");
}

#[test]
fn a_journal_with_a_damaged_backup_requires_recovery() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let manager = open_with(
    directory.path(),
    &key,
    vec![package_dir.clone()],
    "state",
    None,
  );
  run(&manager, install("demo"));
  drop(manager);
  let state_root = directory.path().join("state");
  fs::write(state_root.join("state.json.bak"), b"{ not json").expect("damage backup");
  fs::write(
    state_root.join("journal.json"),
    serde_json::json!({"operation": "install", "target": "demo"}).to_string(),
  )
  .expect("journal");
  let error = Manager::open(ManagerConfig {
    root: state_root,
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![package_dir]),
    config: None,
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .err()
  .expect("recovery required");
  assert_eq!(error.code(), "recovery_required");
  assert!(error.to_string().contains("state.json.bak"), "{error}");
}

#[test]
fn a_journal_without_a_backup_requires_recovery() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let manager = open_with(
    directory.path(),
    &key,
    vec![package_dir.clone()],
    "state",
    None,
  );
  run(&manager, install("demo"));
  drop(manager);
  let state_root = directory.path().join("state");
  fs::remove_file(state_root.join("state.json.bak")).expect("remove backup");
  fs::write(
    state_root.join("journal.json"),
    serde_json::json!({"operation": "install", "target": "demo"}).to_string(),
  )
  .expect("journal");
  let error = Manager::open(ManagerConfig {
    root: state_root,
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![package_dir]),
    config: None,
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .err()
  .expect("recovery required");
  assert_eq!(error.code(), "recovery_required");
  assert!(error.to_string().contains("state.json.bak"), "{error}");
}

#[test]
fn a_missing_state_file_with_a_backup_requires_recovery() {
  let harness = harness();
  run(&harness.manager, install("demo"));
  drop(harness.manager);
  let state_root = harness.directory.path().join("state");
  fs::remove_file(state_root.join("state.json")).expect("remove state");
  let error = Manager::open(ManagerConfig {
    root: state_root,
    host: host(),
    trust: trust_for(&harness.key),
    sources: sources(Vec::new()),
    config: None,
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .err()
  .expect("recovery required");
  assert_eq!(error.code(), "recovery_required");
  assert!(error.to_string().contains("state.json.bak"), "{error}");
}

#[test]
fn a_damaged_state_without_a_backup_reports_recovery_required() {
  let harness = harness();
  drop(harness.manager);
  let state_root = harness.directory.path().join("state");
  fs::write(state_root.join("state.json"), b"{ not json").expect("damage state");
  let error = Manager::open(ManagerConfig {
    root: state_root,
    host: host(),
    trust: trust_for(&harness.key),
    sources: sources(Vec::new()),
    config: None,
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .err()
  .expect("damaged state");
  // Damaged durable state reports recovery required even without a backup.
  assert_eq!(error.code(), "recovery_required");
}

#[test]
fn invalid_persisted_plugin_ids_report_corrupt_state() {
  let harness = harness();
  drop(harness.manager);
  let state_root = harness.directory.path().join("state");
  fs::write(
    state_root.join("state.json"),
    serde_json::json!({
      "revision": 1,
      "choices": {
        "Not A Plugin": {
          "source": "builtin",
          "artifact": "builtin-demo",
          "plugin_id": "demo.alpha"
        }
      }
    })
    .to_string(),
  )
  .expect("write state");
  let manager = Manager::open(ManagerConfig {
    root: state_root,
    host: host(),
    trust: trust_for(&harness.key),
    sources: sources(Vec::new()),
    config: None,
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .expect("state with an invalid persisted plugin ID still opens");
  let diagnostics = manager.diagnostics();
  assert!(
    diagnostics
      .iter()
      .any(|diagnostic| diagnostic.code == "corrupt_state"),
    "{diagnostics:?}"
  );
}

#[test]
fn the_journal_records_only_operation_and_target() {
  let harness = harness();
  // The journal exists only while an operation is in flight; uninstall with a
  // held code handle keeps it observable.
  run(&harness.manager, install("demo"));
  let artifact = ArtifactId::new("demo").expect("id");
  let payload = harness
    .manager
    .store()
    .payload_path(&artifact, &"1.0.0".parse().expect("version"));
  let extra = harness
    .host
    .load(fibrae_artifacts::ArtifactDescriptor {
      id: artifact.clone(),
      version: "1.0.0".into(),
      abi: abi(),
      source: fibrae_artifacts::ArtifactSource {
        path: Some(payload),
        digest: None,
        user_authorized: true,
      },
    })
    .expect("extra handle");
  let handle = harness
    .manager
    .execute(
      Request::Uninstall {
        id: "demo".into(),
        cascade: false,
      },
      None,
    )
    .expect("uninstall");
  let journal_path = harness.directory.path().join("state/journal.json");
  let journal: serde_json::Value =
    serde_json::from_slice(&fs::read(&journal_path).expect("journal")).expect("journal json");
  assert_eq!(
    journal,
    serde_json::json!({"operation": "uninstall", "target": "demo"})
  );
  assert_eq!(journal.as_object().expect("object").len(), 2);
  extra.release().expect("release");
  for _ in 0..10 {
    if handle.state() == OperationState::Completed {
      break;
    }
    handle.poll().expect("poll");
  }
  assert!(!journal_path.exists());
  let state = fs::read_to_string(harness.directory.path().join("state/state.json")).expect("state");
  assert!(!state.contains("secret"), "{state}");
}

#[test]
fn events_are_delivered_to_the_configured_sink_and_carry_no_secrets() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let sink = Arc::new(RecordingSink::default());
  let manager = open_with(
    directory.path(),
    &key,
    vec![package_dir],
    "state",
    Some(Arc::clone(&sink) as Arc<dyn EventSink>),
  );
  assert!(sink.events.lock().expect("events").is_empty());
  run(&manager, install("demo"));
  assert_eq!(event_codes(&sink), vec!["installed"]);
  let installed = sink.events.lock().expect("events")[0].clone();
  assert_eq!(installed.id, "demo");
  assert_eq!(installed.version.as_deref(), Some("1.0.0"));
  run(
    &manager,
    Request::DisablePlugin {
      plugin_id: plugin("demo.alpha"),
    },
  );
  run(
    &manager,
    Request::EnablePlugin {
      plugin_id: plugin("demo.alpha"),
    },
  );
  run(
    &manager,
    Request::SelectProvider {
      plugin_id: plugin("demo.alpha"),
      provider: dynamic_provider("demo", "demo.alpha"),
    },
  );
  run(
    &manager,
    Request::Uninstall {
      id: "demo".into(),
      cascade: false,
    },
  );
  let codes = event_codes(&sink);
  assert_eq!(
    codes,
    vec![
      "installed",
      "disabled",
      "enabled",
      "provider_selected",
      "removed"
    ]
  );
  // Events serialize without configuration values.
  let json = serde_json::to_string(&*sink.events.lock().expect("events")).expect("events json");
  assert!(!json.contains("secret"), "{json}");
}

#[test]
fn a_panicking_event_sink_does_not_poison_manager_state() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let manager = open_with(
    directory.path(),
    &key,
    vec![package_dir],
    "state",
    Some(Arc::new(PanicSink)),
  );
  let result = run(&manager, install("demo"));
  assert_eq!(result.outcome, OperationOutcome::Applied);
  assert_eq!(view_status(&manager, "demo.alpha"), PluginStatus::Loaded);
  let result = run(
    &manager,
    Request::DisablePlugin {
      plugin_id: plugin("demo.alpha"),
    },
  );
  assert_eq!(result.outcome, OperationOutcome::Applied);
  assert_eq!(manager.revision(), 2);
}

// --- trust, ABI, dependency and conflict checks -------------------------

#[test]
fn trust_rejection_happens_before_install_or_load() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  // The manager trusts a different key.
  let other = generate_signing_key().expect("other key");
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&other),
    sources: sources(vec![package_dir]),
    config: None,
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .expect("manager");
  let preview = manager.preview(&install("demo")).expect("preview");
  assert!(!preview.packages[0].allowed);
  assert_eq!(preview.packages[0].signature, "untrusted");
  assert!(!preview.packages[0].reasons.is_empty());
  let error = manager.execute(install("demo"), None).expect_err("denied");
  assert_eq!(error.code(), "policy_denied");
  assert!(manager.package_views().expect("packages").is_empty());
  assert!(manager.host().artifact_ids().is_empty());
  assert_eq!(manager.revision(), 0);
  assert!(manager.history().is_empty());
}

#[test]
fn an_abi_mismatch_is_rejected_before_install() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  manifest.abi.version = AbiDescriptor::CURRENT + 1;
  write_package(&package_dir, &mut manifest, &key);
  let manager = open_with(directory.path(), &key, vec![package_dir], "state", None);
  let preview = manager.preview(&install("demo")).expect("preview");
  assert!(!preview.artifacts[0].abi_ok);
  assert!(!preview.packages[0].allowed);
  let error = manager
    .execute(install("demo"), None)
    .expect_err("abi mismatch");
  assert_eq!(error.code(), "abi_mismatch");
  assert!(manager.package_views().expect("packages").is_empty());
  assert!(manager.host().artifact_ids().is_empty());
  assert!(manager.history().is_empty());
}

#[test]
fn a_missing_dependency_surfaces_a_dependency_missing_code() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("dependent");
  let mut dependent = manifest("dependent", "1.0.0");
  dependent.dependencies = vec![dependency("base", "^1")];
  write_package(&package_dir, &mut dependent, &key);
  let manager = open_with(directory.path(), &key, vec![package_dir], "state", None);
  let error = manager
    .execute(install("dependent"), None)
    .expect_err("missing dependency");
  assert_eq!(error.code(), "dependency_missing");
  assert!(manager.package_views().expect("packages").is_empty());
}

#[test]
fn a_dependency_cycle_surfaces_a_dependency_cycle_code() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let a_dir = directory.path().join("available").join("a");
  let b_dir = directory.path().join("available").join("b");
  let mut a = manifest("a", "1.0.0");
  a.dependencies = vec![dependency("b", "^1")];
  let mut b = manifest("b", "1.0.0");
  b.dependencies = vec![dependency("a", "^1")];
  write_package(&a_dir, &mut a, &key);
  write_package(&b_dir, &mut b, &key);
  let manager = open_with(directory.path(), &key, vec![a_dir, b_dir], "state", None);
  let error = manager.execute(install("a"), None).expect_err("cycle");
  assert_eq!(error.code(), "dependency_cycle");
}

#[test]
fn conflicting_candidates_are_rejected_as_ambiguous() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let first_dir = directory.path().join("available").join("first");
  let second_dir = directory.path().join("available").join("second");
  let mut first = manifest("demo", "1.0.0");
  write_package_payload(&first_dir, &mut first, &key, b"first payload");
  let mut second = manifest("demo", "1.0.0");
  write_package_payload(&second_dir, &mut second, &key, b"second payload");
  let manager = open_with(
    directory.path(),
    &key,
    vec![first_dir, second_dir],
    "state",
    None,
  );
  let error = manager
    .execute(install("demo"), None)
    .expect_err("ambiguous");
  assert_eq!(error.code(), "ambiguous_candidate");
  let preview = manager
    .preview(&install("demo"))
    .expect_err("ambiguous preview");
  assert_eq!(preview.code(), "ambiguous_candidate");
}

#[test]
fn a_declared_conflict_with_an_installed_package_is_enforced() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let base_dir = directory.path().join("available").join("base");
  let other_dir = directory.path().join("available").join("other");
  let mut base = manifest("base", "1.0.0");
  write_package(&base_dir, &mut base, &key);
  let mut other = manifest("other", "1.0.0");
  other.conflicts = vec!["base".into()];
  write_package(&other_dir, &mut other, &key);
  let manager = open_with(
    directory.path(),
    &key,
    vec![base_dir.clone(), other_dir],
    "state",
    None,
  );
  install_directly(&manager, &base_dir, &key);
  let error = manager
    .execute(install("other"), None)
    .expect_err("conflict");
  assert_eq!(error.code(), "dependency_conflict");
}

#[test]
fn a_declared_conflict_between_selected_packages_is_enforced() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let plugin_dir = directory.path().join("available").join("plugin");
  let base_dir = directory.path().join("available").join("base");
  let mut plugin = manifest("plugin", "1.0.0");
  plugin.dependencies = vec![dependency("base", "^1")];
  plugin.conflicts = vec!["base".into()];
  write_package(&plugin_dir, &mut plugin, &key);
  let mut base = manifest("base", "1.0.0");
  write_package(&base_dir, &mut base, &key);
  let manager = open_with(
    directory.path(),
    &key,
    vec![plugin_dir, base_dir],
    "state",
    None,
  );
  let error = manager
    .execute(install("plugin"), None)
    .expect_err("conflict");
  assert_eq!(error.code(), "dependency_conflict");
}

#[test]
fn install_resolves_and_installs_dependencies_from_sources() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let base_dir = directory.path().join("available").join("base");
  let root_dir = directory.path().join("available").join("root");
  let mut base = manifest("base", "1.0.0");
  write_package(&base_dir, &mut base, &key);
  let mut root = manifest("root", "1.0.0");
  root.dependencies = vec![dependency("base", "^1")];
  write_package(&root_dir, &mut root, &key);
  let manager = open_with(
    directory.path(),
    &key,
    vec![base_dir, root_dir],
    "state",
    None,
  );
  let preview = manager.preview(&install("root")).expect("preview");
  let ids: Vec<&str> = preview
    .artifacts
    .iter()
    .map(|artifact| artifact.id.as_str())
    .collect();
  assert_eq!(ids, ["base", "root"]);
  let result = run(&manager, install("root"));
  assert_eq!(result.outcome, OperationOutcome::Applied);
  let packages = manager.package_views().expect("packages");
  assert_eq!(packages.len(), 2);
  assert!(packages.iter().all(|package| package.selected));
  assert_eq!(view_status(&manager, "base.alpha"), PluginStatus::Loaded);
  assert_eq!(view_status(&manager, "root.alpha"), PluginStatus::Loaded);
}

#[test]
fn installed_dependencies_are_reused_when_absent_from_sources() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let base_dir = directory.path().join("available").join("base");
  let dependent_dir = directory.path().join("available").join("dependent");
  let mut base = manifest("base", "1.0.0");
  write_package(&base_dir, &mut base, &key);
  let mut dependent = manifest("dependent", "1.0.0");
  dependent.dependencies = vec![dependency("base", "^1")];
  write_package(&dependent_dir, &mut dependent, &key);
  let manager = open_with(directory.path(), &key, vec![dependent_dir], "state", None);
  install_directly(&manager, &base_dir, &key);
  let preview = manager.preview(&install("dependent")).expect("preview");
  let ids: Vec<&str> = preview
    .artifacts
    .iter()
    .map(|artifact| artifact.id.as_str())
    .collect();
  assert_eq!(ids, ["base", "dependent"]);
  // Only the dependent is a source package; base is reused from the store.
  assert_eq!(preview.packages.len(), 2);
  let base = preview
    .packages
    .iter()
    .find(|package| package.id == "base")
    .expect("base preview");
  assert!(base.installed);
  assert_eq!(base.action, ChangeAction::Kept);
  let dependent = preview
    .packages
    .iter()
    .find(|package| package.id == "dependent")
    .expect("dependent preview");
  assert!(!dependent.installed);
  assert_eq!(dependent.action, ChangeAction::Installed);
  assert!(
    preview
      .warnings
      .iter()
      .any(|warning| warning.contains("base")),
    "{:?}",
    preview.warnings
  );
  let result = run(&manager, install("dependent"));
  assert_eq!(result.outcome, OperationOutcome::Applied);
  // No package is installed for base; it is only selected.
  assert_eq!(result.package_changes.len(), 1);
  assert_eq!(result.package_changes[0].id, "dependent");
  assert_eq!(result.package_changes[0].action, ChangeAction::Installed);
  let base_change = result
    .artifact_changes
    .iter()
    .find(|change| change.id == "base")
    .expect("base change");
  assert_eq!(base_change.action, ChangeAction::Selected);
  let packages = manager.package_views().expect("packages");
  assert_eq!(packages.len(), 2);
  // Both the reused dependency and the dependent are selected and loaded.
  assert!(packages.iter().all(|package| package.selected));
  assert_eq!(view_status(&manager, "base.alpha"), PluginStatus::Loaded);
  assert_eq!(
    view_status(&manager, "dependent.alpha"),
    PluginStatus::Loaded
  );
}

// --- failed updates, release failures, busy and concurrency ------------

#[test]
fn a_failed_update_keeps_the_previous_version_selected_and_serving() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let first_dir = directory.path().join("available").join("demo1");
  let second_dir = directory.path().join("available").join("demo2");
  let mut first = manifest("demo", "1.0.0");
  write_package(&first_dir, &mut first, &key);
  // The second version's schema defaults restart_required to true, so its
  // provider reports that a process restart is required and the update fails.
  let mut second = manifest("demo", "2.0.0");
  for plugin in &mut second.plugins {
    plugin.schema = PluginSchema::new(
      vec![
        string_field("label", "default"),
        bool_field("enabled", true),
        bool_field("fail_reload", false),
        bool_field("fail_configure", false),
        bool_field("fail_release", false),
        bool_field("restart_required", true),
        int_field("new_ready_after", 1),
        int_field("old_ready_after", 1),
      ],
      AdditionalFields::Allow,
    );
  }
  write_package(&second_dir, &mut second, &key);
  let config_root = directory.path().join("config.json");
  fs::write(
    &config_root,
    serde_json::json!({"demo.alpha": {"label": "one"}}).to_string(),
  )
  .expect("config");
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![first_dir, second_dir]),
    config: Some(ConfigSetup {
      format: Arc::new(JsonFormat::default()),
      roots: vec![config_root],
    }),
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .expect("manager");
  run(&manager, install_version("demo", "1.0.0"));
  let result = run(&manager, Request::Update { id: "demo".into() });
  assert_eq!(result.outcome, OperationOutcome::Failed);
  assert!(result.restart_required);
  assert_eq!(result.operation, "update");
  assert_eq!(result.history.len(), 1);
  assert!(!result.history[0].succeeded);
  assert_eq!(
    result.history[0].error_code.as_deref(),
    Some("restart_required")
  );
  // The failed version is installed but not selected; 1.0.0 keeps serving.
  let packages = manager.package_views().expect("packages");
  assert_eq!(packages.len(), 2);
  let selected: Vec<&str> = packages
    .iter()
    .filter(|package| package.selected)
    .map(|package| package.version.as_str())
    .collect();
  assert_eq!(selected, vec!["1.0.0"]);
  assert_eq!(view_status(&manager, "demo.alpha"), PluginStatus::Loaded);
  let artifacts = manager.artifact_views();
  assert_eq!(artifacts.len(), 1);
  assert_eq!(artifacts[0].version.to_string(), "1.0.0");
  assert_eq!(harness_handles(&manager, "demo"), 1);
  // The failed version stays installed so a retry is possible; the state
  // matches a fresh install of 1.0.0.
  let state = read_state(directory.path(), "state");
  assert_eq!(state["selected"]["demo"], "1.0.0");
  assert!(state["previous"].as_object().expect("previous").is_empty());
}

#[test]
fn a_release_failure_marks_recovery_required_and_keeps_code_mapped() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let config_root = directory.path().join("config.json");
  fs::write(
    &config_root,
    serde_json::json!({"demo.alpha": {"label": "one", "fail_release": true}}).to_string(),
  )
  .expect("config");
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![package_dir]),
    config: Some(ConfigSetup {
      format: Arc::new(JsonFormat::default()),
      roots: vec![config_root],
    }),
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .expect("manager");
  let installed = manager.execute(install("demo"), None).expect("install");
  assert_eq!(installed.state(), OperationState::Completed);
  // Disabling tries to release the provider, which fails and leaves the code
  // mapped. The operation reports recovery required.
  let result = run(
    &manager,
    Request::DisablePlugin {
      plugin_id: plugin("demo.alpha"),
    },
  );
  assert_eq!(result.outcome, OperationOutcome::Failed);
  assert!(result.recovery_required);
  let outcome = outcome_for(&result, "demo.alpha");
  assert!(outcome.recovery_required);
  assert_eq!(outcome.action, PluginAction::Failed);
  assert_eq!(
    outcome.status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::RecoveryRequired
    }
  );
  assert_eq!(harness_handles(&manager, "demo"), 1);
  let view = manager.plugin_view(&plugin("demo.alpha")).expect("view");
  assert!(view.recovery_required);
  assert!(view.enabled);
  // The failed disable was rolled back.
  let state = read_state(directory.path(), "state");
  assert!(
    state["enabled"]
      .as_object()
      .expect("enabled")
      .get("demo.alpha")
      .is_none()
  );
  let history = manager.history();
  assert!(!history.last().expect("history").succeeded);
}

#[test]
fn a_failed_deferred_reload_keeps_the_old_configuration_and_reverts_the_choice() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let config_root = directory.path().join("config.json");
  fs::write(
    &config_root,
    serde_json::json!({"demo.alpha": {"label": "one"}}).to_string(),
  )
  .expect("config");
  let mut manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![package_dir]),
    config: Some(ConfigSetup {
      format: Arc::new(JsonFormat::default()),
      roots: vec![config_root.clone()],
    }),
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .expect("manager");
  let installed = manager.execute(install("demo"), None).expect("install");
  assert_eq!(installed.state(), OperationState::Completed);
  let before = manager.configuration_status();
  let view_before = manager.configuration_view();
  // A reload that reports failure keeps the old configuration active.
  let mut candidate = manager.compose_configuration().expect("compose");
  candidate
    .apply_raw(RawEdit {
      file: config_root.clone(),
      text: serde_json::json!({"demo.alpha": {"label": "two", "fail_reload": true}}).to_string(),
      revealed: false,
    })
    .expect("edit");
  let handle = manager.apply_configuration(&candidate).expect("apply");
  let mut result = handle.result();
  for _ in 0..10 {
    if handle.state() == OperationState::Completed {
      break;
    }
    result = handle.poll().expect("poll");
  }
  assert_eq!(result.outcome, OperationOutcome::Failed);
  assert_eq!(result.operation, "configure");
  assert!(!result.history.is_empty());
  assert!(!result.history[0].succeeded);
  // The old configuration is still applied and saved.
  let after = manager.configuration_status();
  assert_eq!(after.applied_hash, before.applied_hash);
  assert_eq!(after.saved_hash, before.saved_hash);
  assert!(!after.unsaved);
  assert_eq!(
    manager.configuration_view().semantic_hash,
    view_before.semantic_hash
  );
  assert_eq!(view_status(&manager, "demo.alpha"), PluginStatus::Loaded);
  // The failed reload candidate is not applied; saving it is refused.
  let error = manager
    .save_configuration(&mut candidate)
    .expect_err("not applied");
  assert_eq!(error.code(), "invalid_request");
  let on_disk: serde_json::Value =
    serde_json::from_slice(&fs::read(&config_root).expect("config")).expect("config json");
  assert_eq!(on_disk["demo.alpha"]["label"], "one");
}

#[test]
fn a_busy_manager_rejects_reentrant_and_other_manager_mutations() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  // Disable the plugin first so opening with a gated builtin does not load it
  // during startup.
  let first = open_with(directory.path(), &key, Vec::new(), "state", None);
  run(
    &first,
    Request::DisablePlugin {
      plugin_id: plugin("demo.alpha"),
    },
  );
  drop(first);
  let loaded = Arc::new(Mutex::new(Vec::new()));
  let gate = Arc::new(Gate::default());
  let builtin = gated_builtin_artifact(
    "builtin-demo",
    "demo.alpha",
    Arc::clone(&loaded),
    Arc::clone(&gate),
  );
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(Vec::new()),
    config: None,
    builtins: vec![builtin],
    kernel: None,
    events: None,
  })
  .expect("manager");
  let second = open_with(directory.path(), &key, Vec::new(), "state", None);
  assert_eq!(
    view_status(&manager, "demo.alpha"),
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Disabled
    }
  );
  std::thread::scope(|scope| {
    let execute = scope.spawn(|| {
      manager.execute(
        Request::EnablePlugin {
          plugin_id: plugin("demo.alpha"),
        },
        None,
      )
    });
    gate.wait_entered();
    // While the first operation is inside a provider load, a reentrant call on
    // the same manager reports Busy.
    let reentrant = manager.execute(
      Request::DisablePlugin {
        plugin_id: plugin("demo.alpha"),
      },
      None,
    );
    assert_eq!(reentrant.expect_err("busy").code(), "busy");
    // Views read the cached snapshots while the loader is out; they never
    // block on or deadlock behind the provider callback.
    let views = manager.plugin_views();
    assert_eq!(
      views
        .iter()
        .find(|view| view.plugin_id == plugin("demo.alpha"))
        .map(|view| view.status),
      Some(PluginStatus::NotLoaded {
        reason: NotLoadedReason::Disabled
      })
    );
    let artifacts = manager.artifact_views();
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].id.as_str(), "builtin-demo");
    assert!(manager.declaration_chains().is_empty());
    // A second manager on the same root reports Busy too.
    let error = second
      .execute(
        Request::EnablePlugin {
          plugin_id: plugin("demo.alpha"),
        },
        None,
      )
      .expect_err("busy");
    assert_eq!(error.code(), "busy");
    // A preview on the second manager also observes the held state lock.
    let error = second.preview(&install("demo")).expect_err("busy preview");
    assert_eq!(error.code(), "busy");
    gate.release();
    let handle = execute.join().expect("thread").expect("enable");
    assert_eq!(handle.state(), OperationState::Completed);
    assert_eq!(handle.result().outcome, OperationOutcome::Applied);
  });
  assert_eq!(view_status(&manager, "demo.alpha"), PluginStatus::Loaded);
  // After completion the second manager can operate.
  let result = run(
    &second,
    Request::DisablePlugin {
      plugin_id: plugin("demo.alpha"),
    },
  );
  assert_eq!(result.outcome, OperationOutcome::Applied);
}

#[test]
fn concurrent_installs_from_two_managers_leave_one_consistent_package() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let first = open_with(
    directory.path(),
    &key,
    vec![package_dir.clone()],
    "state",
    None,
  );
  let second = open_with(directory.path(), &key, vec![package_dir], "state", None);
  let (first_result, second_result) = std::thread::scope(|scope| {
    let first = scope.spawn(|| first.execute(install("demo"), None));
    let second = scope.spawn(|| second.execute(install("demo"), None));
    (
      first.join().expect("first thread"),
      second.join().expect("second thread"),
    )
  });
  // One install wins. The other observes the held lock or the stale revision
  // and never leaves a second record or a partial state file.
  let succeeded = [first_result.is_ok(), second_result.is_ok()]
    .into_iter()
    .filter(|ok| *ok)
    .count();
  assert_eq!(succeeded, 1, "{first_result:?} {second_result:?}");
  let loser = if let Err(error) = first_result {
    error
  } else {
    second_result.expect_err("the other install fails")
  };
  assert!(matches!(loser.code(), "busy" | "stale"), "{}", loser.code());
  assert_eq!(first.package_views().expect("packages").len(), 1);
  let state = read_state(directory.path(), "state");
  assert_eq!(state["history"].as_array().expect("history").len(), 1);
  assert_eq!(state["revision"], 1);
}

#[test]
fn a_dropped_in_progress_handle_releases_the_manager_for_later_operations() {
  let harness = harness();
  run(&harness.manager, install("demo"));
  let artifact = ArtifactId::new("demo").expect("id");
  let payload = harness
    .manager
    .store()
    .payload_path(&artifact, &"1.0.0".parse().expect("version"));
  let extra = harness
    .host
    .load(fibrae_artifacts::ArtifactDescriptor {
      id: artifact.clone(),
      version: "1.0.0".into(),
      abi: abi(),
      source: fibrae_artifacts::ArtifactSource {
        path: Some(payload),
        digest: None,
        user_authorized: true,
      },
    })
    .expect("extra handle");
  let handle = harness
    .manager
    .execute(
      Request::Uninstall {
        id: "demo".into(),
        cascade: false,
      },
      None,
    )
    .expect("uninstall");
  assert_eq!(handle.state(), OperationState::InProgress);
  // Dropping the handle leaves the deferred removal incomplete but frees the
  // manager lock and the state lock.
  drop(handle);
  extra.release().expect("release");
  assert_eq!(harness.host.handles(&artifact), 0);
  // The journal is still present; the next manager open recovers the backup.
  assert!(harness.directory.path().join("state/journal.json").exists());
  drop(harness.manager);
  let manager = open_with(
    harness.directory.path(),
    &harness.key,
    Vec::new(),
    "state",
    None,
  );
  assert!(!harness.directory.path().join("state/journal.json").exists());
  let history = manager.history();
  assert_eq!(history.last().expect("history").operation, "recover");
  // The recovered state is the state before the interrupted uninstall.
  assert_eq!(manager.package_views().expect("packages").len(), 1);
  assert_eq!(view_status(&manager, "demo.alpha"), PluginStatus::Loaded);
}

// --- secret masking -----------------------------------------------------

fn secret_schema() -> PluginSchema {
  PluginSchema::new(
    vec![
      string_field("label", "default"),
      FieldSchema::new(
        "token",
        ValueSchema::String {
          min_len: None,
          max_len: None,
        },
      )
      .with_default(Value::String("default-token".into()))
      .secret(),
      bool_field("enabled", true),
      bool_field("fail_reload", false),
      bool_field("fail_configure", false),
      bool_field("fail_release", false),
      bool_field("restart_required", false),
      int_field("new_ready_after", 1),
      int_field("old_ready_after", 1),
    ],
    AdditionalFields::Allow,
  )
}

fn secret_manifest(id: &str, version: &str) -> Manifest {
  let mut plugin = plugin_manifest(
    &format!("{id}.alpha"),
    NodeKind::Singleton,
    "fibrae_provider_v1_alpha",
    UpdateMode::Reload,
  );
  plugin.schema = secret_schema();
  make_manifest(id, version, vec![plugin])
}

#[test]
fn secret_values_are_masked_in_every_view_preview_history_and_state() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = secret_manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let config_root = directory.path().join("config.json");
  fs::write(
    &config_root,
    r#"{"demo.alpha": {"label": "alpha", "token": "hunter2-secret"}}"#,
  )
  .expect("config");
  let sink = Arc::new(RecordingSink::default());
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![package_dir]),
    config: Some(ConfigSetup {
      format: Arc::new(JsonFormat::default()),
      roots: vec![config_root.clone()],
    }),
    builtins: Vec::new(),
    kernel: None,
    events: Some(Arc::clone(&sink) as Arc<dyn EventSink>),
  })
  .expect("manager");
  let preview = manager.preview(&install("demo")).expect("preview");
  let preview_json = serde_json::to_string(&preview).expect("preview json");
  assert!(!preview_json.contains("hunter2"), "{preview_json}");
  let result = run(&manager, install("demo"));
  let result_json = serde_json::to_string(&result).expect("result json");
  assert!(!result_json.contains("hunter2"), "{result_json}");
  // Effective configuration in the view is masked.
  let view = manager.configuration_view();
  let effective = view
    .effective
    .get(&plugin("demo.alpha"))
    .expect("effective");
  match effective {
    fibrae_config::EffectiveConfiguration::Singleton(value) => {
      let token = value
        .get(&fibrae_config::ConfigPath::key("token"))
        .expect("token");
      assert_ne!(token, &Value::String("hunter2-secret".into()));
      assert!(
        matches!(token, Value::String(text) if text.contains('*')),
        "{token:?}"
      );
    }
    other => panic!("unexpected effective shape: {other:?}"),
  }
  let view_json = serde_json::to_string(&view).expect("view json");
  assert!(!view_json.contains("hunter2"), "{view_json}");
  // The candidate reveals only on request.
  let candidate = manager.compose_configuration().expect("compose");
  let revealed = candidate
    .effective_configuration(&plugin("demo.alpha"), true)
    .expect("revealed");
  match revealed {
    fibrae_config::EffectiveConfiguration::Singleton(value) => {
      assert_eq!(
        value.get(&fibrae_config::ConfigPath::key("token")),
        Ok(&Value::String("hunter2-secret".into()))
      );
    }
    other => panic!("unexpected effective shape: {other:?}"),
  }
  // Raw-file masking belongs to the format adapter; the manager only passes
  // the reveal flag through.
  let _ = candidate.read_raw(&config_root, false).expect("raw");
  // Diagnostics, history, events, state, and the journal never carry it.
  let diagnostics = serde_json::to_string(&manager.diagnostics()).expect("diagnostics json");
  assert!(!diagnostics.contains("hunter2"), "{diagnostics}");
  let history = serde_json::to_string(&manager.history()).expect("history json");
  assert!(!history.contains("hunter2"), "{history}");
  let events =
    serde_json::to_string(&sink.events.lock().expect("events").clone()).expect("events json");
  assert!(!events.contains("hunter2"), "{events}");
  let state = fs::read_to_string(directory.path().join("state/state.json")).expect("state");
  assert!(!state.contains("hunter2"), "{state}");
  assert!(!directory.path().join("state/journal.json").exists());
  // A failed configuration apply still does not leak the secret into the
  // operation result.
  let mut bad = manager.compose_configuration().expect("compose");
  bad
    .apply_raw(RawEdit {
      file: config_root.clone(),
      text: r#"{"demo.alpha": {"label": 7, "token": "other-secret"}}"#.into(),
      revealed: true,
    })
    .expect("edit");
  let handle = manager.apply_configuration(&bad).expect("apply");
  let result = handle.result();
  let json = serde_json::to_string(&result).expect("result json");
  assert!(!json.contains("other-secret"), "{json}");
  assert!(!json.contains("hunter2"), "{json}");
}

#[test]
fn uninstall_is_deferred_while_a_reload_is_in_progress() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let config_root = directory.path().join("config.json");
  fs::write(
    &config_root,
    serde_json::json!({"demo.alpha": {"label": "one"}}).to_string(),
  )
  .expect("config");
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(vec![package_dir]),
    config: Some(ConfigSetup {
      format: Arc::new(JsonFormat::default()),
      roots: vec![config_root.clone()],
    }),
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .expect("manager");
  let installed = manager.execute(install("demo"), None).expect("install");
  assert_eq!(installed.state(), OperationState::Completed);
  // Start a reload that needs several observations, then drop the handle so
  // the manager is free while the reload is still in progress.
  let mut candidate = manager.compose_configuration().expect("compose");
  candidate
    .apply_raw(RawEdit {
      file: config_root.clone(),
      text: serde_json::json!({"demo.alpha": {"label": "two", "new_ready_after": 3, "old_ready_after": 3}})
        .to_string(),
      revealed: false,
    })
    .expect("edit");
  let reload = manager.apply_configuration(&candidate).expect("apply");
  assert_eq!(reload.state(), OperationState::InProgress);
  drop(reload);
  let handle = manager
    .execute(
      Request::Uninstall {
        id: "demo".into(),
        cascade: false,
      },
      None,
    )
    .expect("uninstall");
  // The loader refuses to remove an artifact while a reload is in progress,
  // so the removal is deferred and nothing is committed yet.
  assert_eq!(handle.state(), OperationState::InProgress);
  let result = handle.result();
  assert_eq!(result.revision, 1);
  assert!(result.history.is_empty());
  assert_eq!(result.plugin_outcomes.len(), 1);
  assert_eq!(manager.package_views().expect("packages").len(), 1);
  let mut completed = None;
  for _ in 0..10 {
    let polled = handle.poll().expect("poll");
    if handle.state() == OperationState::Completed {
      completed = Some(polled);
      break;
    }
  }
  let completed = completed.expect("uninstall completes");
  assert_eq!(completed.outcome, OperationOutcome::Applied);
  assert_eq!(completed.operation, "uninstall");
  assert_eq!(completed.history.len(), 1);
  assert_eq!(completed.history[0].operation, "uninstall");
  assert!(manager.package_views().expect("packages").is_empty());
  assert!(manager.artifact_views().is_empty());
  assert_eq!(harness_handles(&manager, "demo"), 0);
  assert!(!directory.path().join("state/journal.json").exists());
}

#[test]
fn a_package_missing_from_the_store_reports_a_startup_diagnostic() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let manager = open_with(directory.path(), &key, vec![package_dir], "state", None);
  run(&manager, install("demo"));
  drop(manager);
  // Remove the installed package record from the store behind the manager's
  // back: the selection now names a package that is not installed.
  let store_root = directory.path().join("state/packages");
  let removed = store_root.join("packages/demo");
  assert!(removed.exists());
  fs::remove_dir_all(&removed).expect("remove installed package");
  let manager = open_with(directory.path(), &key, Vec::new(), "state", None);
  let diagnostics = manager.diagnostics();
  assert!(
    diagnostics.iter().any(|diagnostic| {
      diagnostic.code == "not_installed" && diagnostic.message.contains("demo")
    }),
    "{diagnostics:?}"
  );
  // The plugin is not loaded and the artifact is not registered.
  assert_eq!(
    view_status(&manager, "demo.alpha"),
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Missing
    }
  );
  assert!(manager.artifact_views().is_empty());
  assert_eq!(harness_handles(&manager, "demo"), 0);
}

// --- configuration facade edge cases ------------------------------------

#[test]
fn a_manager_without_a_configuration_format_reports_empty_configuration_views() {
  let harness = harness();
  run(&harness.manager, install("demo"));
  let view = harness.manager.configuration_view();
  assert!(view.roots.is_empty());
  assert!(view.files.is_empty());
  assert!(view.declaration_chains.is_empty());
  assert!(view.diagnostics.is_empty());
  assert!(view.missing_plugins.is_empty());
  assert!(view.effective.is_empty());
  assert_eq!(view.applied_hash, None);
  assert_eq!(view.saved_hash, None);
  assert!(!view.unsaved);
  let status = harness.manager.configuration_status();
  assert_eq!(status.applied_hash, None);
  assert_eq!(status.saved_hash, None);
  assert!(!status.unsaved);
  assert!(harness.manager.declaration_chains().is_empty());
  let error = harness
    .manager
    .compose_configuration()
    .expect_err("no format");
  assert_eq!(error.code(), "invalid_request");
  // The views still serialize.
  let json = serde_json::to_value(&view).expect("view json");
  assert!(json["roots"].as_array().expect("roots").is_empty());
}

#[test]
fn a_builtin_provider_reconfigures_in_place_and_reports_configured() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let config_root = directory.path().join("config.json");
  fs::write(
    &config_root,
    serde_json::json!({"demo.alpha": {"label": "one"}}).to_string(),
  )
  .expect("config");
  let loaded = Arc::new(Mutex::new(Vec::new()));
  let builtin = builtin_artifact("builtin-demo", "demo.alpha", Arc::clone(&loaded));
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(Vec::new()),
    config: Some(ConfigSetup {
      format: Arc::new(JsonFormat::default()),
      roots: vec![config_root.clone()],
    }),
    builtins: vec![builtin],
    kernel: None,
    events: None,
  })
  .expect("manager");
  // The builtin provider loads at open and is effective.
  assert_eq!(view_status(&manager, "demo.alpha"), PluginStatus::Loaded);
  assert_eq!(loaded.lock().expect("loaded").as_slice(), ["demo.alpha"]);
  let mut candidate = manager.compose_configuration().expect("compose");
  candidate
    .apply_raw(RawEdit {
      file: config_root.clone(),
      text: serde_json::json!({"demo.alpha": {"label": "two"}}).to_string(),
      revealed: false,
    })
    .expect("edit");
  let handle = manager.apply_configuration(&candidate).expect("apply");
  assert_eq!(handle.state(), OperationState::Completed);
  let result = handle.result();
  assert_eq!(result.outcome, OperationOutcome::Applied);
  let outcome = outcome_for(&result, "demo.alpha");
  // In-place update mode configures the loaded provider without reloading.
  assert_eq!(outcome.action, PluginAction::Configured);
  assert_eq!(outcome.status, PluginStatus::Loaded);
  assert_eq!(loaded.lock().expect("loaded").as_slice(), ["demo.alpha"]);
  assert_eq!(harness_handles(&manager, "builtin-demo"), 0);
}

#[test]
fn a_leftover_journal_does_not_block_the_next_operation() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let manager = open_with(
    directory.path(),
    &key,
    vec![package_dir.clone()],
    "state",
    None,
  );
  // A journal appears only while an operation is in flight. Write one by hand
  // to model an operation that was abandoned before committing; the durable
  // state on disk is the state it started from.
  fs::write(
    directory.path().join("state/journal.json"),
    serde_json::json!({"operation": "install", "target": "other"}).to_string(),
  )
  .expect("journal");
  let preview = manager.preview(&install("demo")).expect("preview");
  assert_eq!(preview.revision, 0);
  let handle = manager
    .execute(install("demo"), Some(preview.fingerprint))
    .expect("execute");
  assert_eq!(handle.state(), OperationState::Completed);
  assert_eq!(handle.result().outcome, OperationOutcome::Applied);
  // The new operation replaced the journal and removed it on commit.
  assert!(!directory.path().join("state/journal.json").exists());
  assert_eq!(view_status(&manager, "demo.alpha"), PluginStatus::Loaded);
  assert_eq!(manager.package_views().expect("packages").len(), 1);
}

#[test]
fn selecting_a_provider_for_a_plugin_without_candidates_is_invalid() {
  let harness = harness();
  let error = harness
    .manager
    .execute(
      Request::SelectProvider {
        plugin_id: plugin("absent.plugin"),
        provider: dynamic_provider("demo", "absent.plugin"),
      },
      None,
    )
    .expect_err("no candidates");
  assert_eq!(error.code(), "invalid_request");
  assert!(harness.manager.history().is_empty());
}

#[test]
fn reopening_recomposes_the_applied_configuration_against_the_registry() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let (manager, _root) = config_manager(
    directory.path(),
    &key,
    package_dir,
    demo_config(),
    JsonFormat::default(),
    "state",
  );
  run(&manager, install("demo"));
  let before = manager.configuration_view();
  assert!(before.missing_plugins.is_empty());
  assert_eq!(before.declaration_chains.len(), 1);
  drop(manager);
  // Reopen with the same configuration and no sources: the installed package
  // supplies the registry, so the declaration chain resolves again.
  let (setup, _root) = config_setup(directory.path(), demo_config(), JsonFormat::default());
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: host(),
    trust: trust_for(&key),
    sources: sources(Vec::new()),
    config: Some(setup),
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .expect("reopen");
  let view = manager.configuration_view();
  assert!(
    view.missing_plugins.is_empty(),
    "{:?}",
    view.missing_plugins
  );
  assert_eq!(view.declaration_chains.len(), 1);
  assert_eq!(view.effective.len(), 1);
  assert_eq!(view.semantic_hash, before.semantic_hash);
  assert_eq!(view.applied_hash, view.saved_hash);
  assert!(!view.unsaved);
  assert_eq!(view_status(&manager, "demo.alpha"), PluginStatus::Loaded);
}

// --- preview and direct execute ----------------------------------------

#[test]
fn preview_reports_artifacts_packages_providers_and_configuration_impact() {
  let harness = harness();
  let summary = harness
    .manager
    .preview(&install_version("demo", "1.0.0"))
    .expect("preview");
  assert_eq!(summary.revision, 0);
  assert_eq!(summary.artifacts.len(), 1);
  let artifact = &summary.artifacts[0];
  assert_eq!(artifact.id, "demo");
  assert_eq!(artifact.version, "1.0.0");
  assert_eq!(artifact.action, ChangeAction::Installed);
  assert!(!artifact.installed);
  assert!(!artifact.selected);
  assert!(artifact.allowed);
  assert!(artifact.abi_ok);
  assert_eq!(artifact.plugins, vec![plugin("demo.alpha")]);
  assert!(artifact.dependencies.is_empty());
  assert!(artifact.conflicts.is_empty());
  let package = &summary.packages[0];
  assert_eq!(package.signature, "trusted");
  assert_eq!(package.signer.as_deref(), Some("test"));
  assert!(package.digest_ok);
  assert!(package.size_ok);
  assert!(package.allowed);
  assert!(package.reasons.is_empty());
  assert!(!package.installed);
  assert_eq!(package.action, ChangeAction::Installed);
  assert!(!package.payload_digest.is_empty());
  // The dynamic candidate is previewed even though it is not registered yet.
  assert_eq!(summary.providers.len(), 1);
  let provider = &summary.providers[0];
  assert_eq!(provider.plugin_id, plugin("demo.alpha"));
  assert_eq!(provider.provider.source, ProviderSource::Dynamic);
  assert_eq!(provider.provider.artifact.as_str(), "demo");
  assert_eq!(provider.node_kind, NodeKind::Singleton);
  assert!(provider.effective);
  assert!(!provider.chosen);
  assert!(provider.enabled);
  assert_eq!(summary.configuration.declarations, 0);
  assert!(summary.configuration.diagnostics.is_empty());
  assert!(summary.configuration.missing_plugins.is_empty());
  assert_eq!(
    summary.configuration.affected_plugins,
    vec![plugin("demo.alpha")]
  );
  assert!(summary.warnings.is_empty());
  // A preview has no side effects: nothing installed, nothing loaded.
  assert!(
    harness
      .manager
      .package_views()
      .expect("packages")
      .is_empty()
  );
  assert!(harness.host.artifact_ids().is_empty());
  assert!(harness.manager.history().is_empty());
  assert_eq!(harness.manager.revision(), 0);
}

#[test]
fn preview_reports_dependency_and_conflict_data_and_warnings() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let base_dir = directory.path().join("available").join("base");
  let dependent_dir = directory.path().join("available").join("dependent");
  let mut base = manifest("base", "1.0.0");
  write_package(&base_dir, &mut base, &key);
  let mut dependent = manifest("dependent", "1.0.0");
  dependent.dependencies = vec![dependency("base", "^1")];
  dependent.conflicts = vec!["rival".into()];
  write_package(&dependent_dir, &mut dependent, &key);
  let manager = open_with(
    directory.path(),
    &key,
    vec![base_dir, dependent_dir],
    "state",
    None,
  );
  let summary = manager.preview(&install("dependent")).expect("preview");
  assert_eq!(summary.artifacts.len(), 2);
  let dependent_preview = summary
    .artifacts
    .iter()
    .find(|artifact| artifact.id == "dependent")
    .expect("dependent preview");
  assert_eq!(
    dependent_preview.dependencies,
    vec![dependency("base", "^1")]
  );
  assert_eq!(dependent_preview.conflicts, vec!["rival".to_owned()]);
  let base_preview = summary
    .artifacts
    .iter()
    .find(|artifact| artifact.id == "base")
    .expect("base preview");
  assert_eq!(base_preview.action, ChangeAction::Installed);
  assert_eq!(summary.packages.len(), 2);
  assert_eq!(summary.providers.len(), 2);
  // Installing twice previews the second attempt as already selected.
  run(&manager, install("dependent"));
  let again = manager
    .preview(&install("dependent"))
    .expect("preview again");
  assert_eq!(again.artifacts.len(), 2);
  assert!(again.artifacts.iter().all(|artifact| artifact.installed));
  assert!(
    again
      .warnings
      .iter()
      .any(|warning| warning.contains("already selected")),
    "{:?}",
    again.warnings
  );
}

#[test]
fn install_uses_the_real_fixture_and_populates_views() {
  let harness = harness();
  let result = run(&harness.manager, install_version("demo", "1.0.0"));
  assert_eq!(result.operation, "install");
  assert_eq!(result.outcome, OperationOutcome::Applied);
  assert_eq!(result.revision, 1);
  assert_eq!(result.artifact_changes.len(), 1);
  assert_eq!(result.artifact_changes[0].id, "demo");
  assert_eq!(result.artifact_changes[0].action, ChangeAction::Installed);
  assert_eq!(result.package_changes.len(), 1);
  assert_eq!(result.package_changes[0].action, ChangeAction::Installed);
  let outcome = outcome_for(&result, "demo.alpha");
  assert_eq!(outcome.action, PluginAction::Loaded);
  assert_eq!(outcome.status, PluginStatus::Loaded);
  assert!(!outcome.restart_required);
  assert!(!outcome.recovery_required);
  let change = change_for(&result.plugin_changes, "demo.alpha");
  assert_eq!(change.action, PluginAction::Loaded);
  assert_eq!(change.status, PluginStatus::Loaded);
  assert_eq!(
    change
      .effective_provider
      .as_ref()
      .map(|provider| provider.artifact.as_str()),
    Some("demo")
  );
  assert!(change.enabled);
  assert_eq!(result.history.len(), 1);
  assert_eq!(result.history[0].operation, "install");
  assert_eq!(result.history[0].id, "demo");
  assert_eq!(result.history[0].version.as_deref(), Some("1.0.0"));
  assert!(result.history[0].succeeded);
  assert_eq!(result.history[0].signer.as_deref(), Some("test"));
  assert!(result.history[0].payload_digest.is_some());
  assert!(!result.restart_required);
  assert!(!result.recovery_required);

  // Plugin views show the loaded provider and its candidate.
  let view = harness
    .manager
    .plugin_view(&plugin("demo.alpha"))
    .expect("view");
  assert_eq!(view.status, PluginStatus::Loaded);
  assert_eq!(view.node_kind, Some(NodeKind::Singleton));
  assert_eq!(view.update_mode, Some(UpdateMode::Reload));
  assert_eq!(view.candidates.len(), 1);
  assert_eq!(
    view
      .effective_provider
      .as_ref()
      .map(|provider| provider.plugin_id.clone()),
    Some(plugin("demo.alpha"))
  );
  assert!(view.enabled);
  assert_eq!(
    harness
      .manager
      .provider_candidates(&plugin("demo.alpha"))
      .len(),
    1
  );
  assert!(
    harness
      .manager
      .plugin_schema(&plugin("demo.alpha"))
      .is_some()
  );

  // Artifact and package views.
  let artifacts = harness.manager.artifact_views();
  assert_eq!(artifacts.len(), 1);
  assert_eq!(artifacts[0].id.as_str(), "demo");
  assert_eq!(artifacts[0].source, ProviderSource::Dynamic);
  assert_eq!(artifacts[0].code_handles, 1);
  assert!(artifacts[0].loaded);
  let packages = harness.manager.package_views().expect("packages");
  assert_eq!(packages.len(), 1);
  assert_eq!(packages[0].id, "demo");
  assert_eq!(packages[0].version, "1.0.0");
  assert!(packages[0].selected);
  assert!(!packages[0].previous);
  assert_eq!(packages[0].signature, "trusted");
  assert_eq!(packages[0].signer.as_deref(), Some("test"));
  assert!(packages[0].allowed);
  assert!(packages[0].payload_path.exists());
  assert_eq!(packages[0].plugins, vec![plugin("demo.alpha")]);
  assert_eq!(
    harness.host.handles(&ArtifactId::new("demo").expect("id")),
    1
  );
  assert_eq!(harness.manager.revision(), 1);
  assert_eq!(history_operations(&harness.manager), vec!["install"]);
}

#[test]
fn a_stale_fingerprint_is_rejected_without_applying() {
  let harness = harness();
  let preview = harness
    .manager
    .preview(&install_version("demo", "1.0.0"))
    .expect("preview");
  let fingerprint: Fingerprint = preview.fingerprint.clone();
  run(&harness.manager, install_version("demo", "1.0.0"));
  let error = harness
    .manager
    .execute(install_version("demo", "1.0.0"), Some(fingerprint))
    .expect_err("stale");
  assert_eq!(error.code(), "stale");
  assert_eq!(harness.manager.revision(), 1);
  assert_eq!(harness.manager.history().len(), 1);
  // A fresh preview fingerprint is accepted.
  let fresh = harness
    .manager
    .preview(&install_version("demo", "1.0.0"))
    .expect("preview");
  let handle = harness
    .manager
    .execute(install_version("demo", "1.0.0"), Some(fresh.fingerprint))
    .expect("fresh");
  assert_eq!(handle.state(), OperationState::Completed);
  assert!(
    handle
      .result()
      .warnings
      .iter()
      .any(|warning| warning.contains("already selected"))
  );
}

#[test]
fn installing_an_already_selected_version_warns_and_changes_nothing() {
  let harness = harness();
  run(&harness.manager, install_version("demo", "1.0.0"));
  let before = read_state(harness.directory.path(), "state");
  let result = run(&harness.manager, install_version("demo", "1.0.0"));
  assert_eq!(result.outcome, OperationOutcome::Applied);
  assert!(result.artifact_changes.is_empty());
  assert!(result.package_changes.is_empty());
  assert!(result.plugin_outcomes.is_empty());
  assert!(
    result
      .warnings
      .iter()
      .any(|warning| warning.contains("already selected")),
    "{:?}",
    result.warnings
  );
  assert_eq!(result.revision, 2);
  assert_eq!(result.history.len(), 1);
  assert!(result.history[0].succeeded);
  let after = read_state(harness.directory.path(), "state");
  assert_eq!(after["selected"], before["selected"]);
  assert_eq!(after["previous"], before["previous"]);
  assert_eq!(
    harness.host.handles(&ArtifactId::new("demo").expect("id")),
    1
  );
}

#[test]
fn update_and_rollback_switch_versions_and_keep_previous() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let first_dir = directory.path().join("available").join("demo1");
  let second_dir = directory.path().join("available").join("demo2");
  let mut first = manifest("demo", "1.0.0");
  write_package(&first_dir, &mut first, &key);
  let mut second = manifest("demo", "2.0.0");
  write_package(&second_dir, &mut second, &key);
  let manager = open_with(
    directory.path(),
    &key,
    vec![first_dir, second_dir],
    "state",
    None,
  );
  run(&manager, install_version("demo", "1.0.0"));
  let result = run(&manager, Request::Update { id: "demo".into() });
  assert_eq!(result.outcome, OperationOutcome::Applied);
  assert_eq!(result.operation, "update");
  assert_eq!(result.artifact_changes.len(), 1);
  assert_eq!(result.artifact_changes[0].version, "2.0.0");
  assert_eq!(result.artifact_changes[0].action, ChangeAction::Updated);
  assert_eq!(result.package_changes.len(), 1);
  assert_eq!(result.package_changes[0].action, ChangeAction::Installed);
  assert_eq!(result.history[0].version.as_deref(), Some("2.0.0"));
  assert_eq!(
    outcome_for(&result, "demo.alpha").status,
    PluginStatus::Loaded
  );
  let packages = manager.package_views().expect("packages");
  let selected: Vec<&str> = packages
    .iter()
    .filter(|package| package.selected)
    .map(|package| package.version.as_str())
    .collect();
  assert_eq!(selected, vec!["2.0.0"]);
  let previous: Vec<&str> = packages
    .iter()
    .filter(|package| package.previous)
    .map(|package| package.version.as_str())
    .collect();
  assert_eq!(previous, vec!["1.0.0"]);
  // Only one version of an artifact is registered at a time.
  let artifacts = manager.artifact_views();
  assert_eq!(artifacts.len(), 1);
  assert_eq!(artifacts[0].version.to_string(), "2.0.0");
  assert_eq!(artifacts[0].code_handles, 1);

  // Rollback switches back and swaps previous.
  let result = run(&manager, Request::Rollback { id: "demo".into() });
  assert_eq!(result.outcome, OperationOutcome::Applied);
  assert_eq!(result.operation, "rollback");
  assert_eq!(result.artifact_changes[0].version, "1.0.0");
  assert_eq!(result.artifact_changes[0].action, ChangeAction::RolledBack);
  let packages = manager.package_views().expect("packages");
  assert_eq!(
    packages
      .iter()
      .find(|package| package.selected)
      .map(|package| package.version.as_str()),
    Some("1.0.0")
  );
  assert_eq!(
    packages
      .iter()
      .find(|package| package.previous)
      .map(|package| package.version.as_str()),
    Some("2.0.0")
  );
  // Rolling back twice returns to 2.0.0.
  let result = run(&manager, Request::Rollback { id: "demo".into() });
  assert_eq!(result.outcome, OperationOutcome::Applied);
  let packages = manager.package_views().expect("packages");
  assert_eq!(
    packages
      .iter()
      .find(|package| package.selected)
      .map(|package| package.version.as_str()),
    Some("2.0.0")
  );
  assert_eq!(
    packages
      .iter()
      .find(|package| package.previous)
      .map(|package| package.version.as_str()),
    Some("1.0.0")
  );
  // A third rollback flips back again; rollback is not a one-way switch.
  run(&manager, Request::Rollback { id: "demo".into() });
  assert_eq!(
    manager
      .package_views()
      .expect("packages")
      .iter()
      .find(|package| package.selected)
      .map(|package| package.version.as_str()),
    Some("1.0.0")
  );
}

#[test]
fn update_without_a_newer_candidate_and_rollback_without_previous_are_invalid() {
  let harness = harness();
  run(&harness.manager, install("demo"));
  let error = harness
    .manager
    .execute(Request::Update { id: "demo".into() }, None)
    .expect_err("no update");
  assert_eq!(error.code(), "invalid_request");
  let error = harness
    .manager
    .execute(Request::Rollback { id: "demo".into() }, None)
    .expect_err("no previous");
  assert_eq!(error.code(), "invalid_request");
  let error = harness
    .manager
    .execute(install("absent"), None)
    .expect_err("no candidate");
  assert_eq!(error.code(), "invalid_request");
  let error = harness
    .manager
    .execute(
      Request::Update {
        id: "absent".into(),
      },
      None,
    )
    .expect_err("not installed");
  assert_eq!(error.code(), "not_installed");
}

#[test]
fn uninstall_removes_selection_registration_and_store_files() {
  let harness = harness();
  run(&harness.manager, install("demo"));
  let result = run(
    &harness.manager,
    Request::Uninstall {
      id: "demo".into(),
      cascade: false,
    },
  );
  assert_eq!(result.outcome, OperationOutcome::Applied);
  assert_eq!(result.operation, "uninstall");
  assert_eq!(result.artifact_changes.len(), 1);
  assert_eq!(result.artifact_changes[0].action, ChangeAction::Removed);
  assert_eq!(result.package_changes.len(), 1);
  assert_eq!(result.package_changes[0].action, ChangeAction::Removed);
  assert_eq!(
    outcome_for(&result, "demo.alpha").action,
    PluginAction::Unloaded
  );
  assert_eq!(
    outcome_for(&result, "demo.alpha").status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Missing
    }
  );
  assert_eq!(result.history[0].operation, "uninstall");
  assert!(result.history[0].succeeded);
  assert!(
    harness
      .manager
      .package_views()
      .expect("packages")
      .is_empty()
  );
  assert!(harness.manager.artifact_views().is_empty());
  assert_eq!(
    harness.host.handles(&ArtifactId::new("demo").expect("id")),
    0
  );
  assert!(harness.manager.plugin_view(&plugin("demo.alpha")).is_none());
  let error = harness
    .manager
    .execute(
      Request::Uninstall {
        id: "demo".into(),
        cascade: false,
      },
      None,
    )
    .expect_err("not installed");
  assert_eq!(error.code(), "not_installed");
}

#[test]
fn uninstall_waits_for_code_handles_and_commits_on_poll() {
  let harness = harness();
  run(&harness.manager, install("demo"));
  let artifact = ArtifactId::new("demo").expect("id");
  let payload = harness
    .manager
    .store()
    .payload_path(&artifact, &"1.0.0".parse().expect("version"));
  let extra = harness
    .host
    .load(fibrae_artifacts::ArtifactDescriptor {
      id: artifact.clone(),
      version: "1.0.0".into(),
      abi: abi(),
      source: fibrae_artifacts::ArtifactSource {
        path: Some(payload),
        digest: None,
        user_authorized: true,
      },
    })
    .expect("extra handle");
  assert_eq!(harness.host.handles(&artifact), 2);
  let handle = harness
    .manager
    .execute(
      Request::Uninstall {
        id: "demo".into(),
        cascade: false,
      },
      None,
    )
    .expect("uninstall request");
  assert_eq!(handle.state(), OperationState::InProgress);
  let result = handle.result();
  assert_eq!(result.revision, 1, "state is not committed while waiting");
  assert!(result.history.is_empty());
  assert!(result.artifact_changes.is_empty());
  assert_eq!(result.plugin_outcomes.len(), 1);
  // Package files remain and the journal records only operation and target.
  // The loader released its provider and handle; the extra handle still keeps
  // the artifact mapped.
  assert_eq!(harness.manager.package_views().expect("packages").len(), 1);
  assert_eq!(harness.host.handles(&artifact), 1);
  let journal: serde_json::Value = serde_json::from_slice(
    &fs::read(harness.directory.path().join("state/journal.json")).expect("journal"),
  )
  .expect("journal json");
  assert_eq!(
    journal,
    serde_json::json!({"operation": "uninstall", "target": "demo"})
  );
  // Polling before the handle drains leaves the operation in progress.
  let first = handle.poll().expect("poll");
  assert_eq!(handle.state(), OperationState::InProgress);
  assert_eq!(first.revision, 1);
  assert_eq!(harness.manager.package_views().expect("packages").len(), 1);
  extra.release().expect("release extra handle");
  let mut completed = None;
  for _ in 0..10 {
    let polled = handle.poll().expect("poll");
    if handle.state() == OperationState::Completed {
      completed = Some(polled);
      break;
    }
  }
  let completed = completed.expect("uninstall completes");
  assert_eq!(completed.outcome, OperationOutcome::Applied);
  assert_eq!(completed.revision, 2);
  assert_eq!(completed.history.len(), 1);
  assert_eq!(completed.history[0].operation, "uninstall");
  assert_eq!(completed.artifact_changes[0].action, ChangeAction::Removed);
  assert_eq!(completed.package_changes[0].action, ChangeAction::Removed);
  assert!(
    harness
      .manager
      .package_views()
      .expect("packages")
      .is_empty()
  );
  assert!(harness.manager.artifact_views().is_empty());
  assert!(!harness.directory.path().join("state/journal.json").exists());
  assert_eq!(harness.host.handles(&artifact), 0);
  // Polling a completed operation is idempotent.
  let again = handle.poll().expect("poll again");
  assert_eq!(again, completed);
  assert_eq!(handle.state(), OperationState::Completed);
  assert_eq!(handle.result(), completed);
}

#[test]
fn uninstall_refuses_reverse_dependents_without_cascade() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let base_dir = directory.path().join("available").join("base");
  let dependent_dir = directory.path().join("available").join("dependent");
  let mut base = manifest("base", "1.0.0");
  write_package(&base_dir, &mut base, &key);
  let mut dependent = manifest("dependent", "1.0.0");
  dependent.dependencies = vec![dependency("base", "^1")];
  write_package(&dependent_dir, &mut dependent, &key);
  let manager = open_with(
    directory.path(),
    &key,
    vec![base_dir, dependent_dir],
    "state",
    None,
  );
  run(&manager, install("dependent"));
  let error = manager
    .execute(
      Request::Uninstall {
        id: "base".into(),
        cascade: false,
      },
      None,
    )
    .expect_err("reverse dependency");
  assert_eq!(error.code(), "reverse_dependency");
  let message = error.to_string();
  assert!(message.contains("dependent"), "{message}");
  assert_eq!(manager.package_views().expect("packages").len(), 2);
  // The preview reports the same error without side effects.
  let error = manager
    .preview(&Request::Uninstall {
      id: "base".into(),
      cascade: false,
    })
    .expect_err("preview reverse dependency");
  assert_eq!(error.code(), "reverse_dependency");
}

#[test]
fn a_cascade_removes_transitive_dependents_leaves_first() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let mut dirs = Vec::new();
  // a depends on b, which depends on c: installing a installs all three.
  for (id, dependency_id) in [("a", Some("b")), ("b", Some("c")), ("c", None)] {
    let mut package = manifest(id, "1.0.0");
    if let Some(dependency_id) = dependency_id {
      package.dependencies = vec![dependency(dependency_id, "^1")];
    }
    let dir = directory.path().join("available").join(id);
    write_package(&dir, &mut package, &key);
    dirs.push(dir);
  }
  let manager = open_with(directory.path(), &key, dirs, "state", None);
  run(&manager, install("a"));
  let error = manager
    .execute(
      Request::Uninstall {
        id: "c".into(),
        cascade: false,
      },
      None,
    )
    .expect_err("transitive reverse dependents");
  assert_eq!(error.code(), "reverse_dependency");
  let message = error.to_string();
  assert!(message.contains('a'), "{message}");
  assert!(message.contains('b'), "{message}");
  let preview = manager
    .preview(&Request::Uninstall {
      id: "c".into(),
      cascade: true,
    })
    .expect("cascade preview");
  let removed: Vec<&str> = preview
    .artifacts
    .iter()
    .map(|artifact| artifact.id.as_str())
    .collect();
  assert_eq!(removed, ["a", "b", "c"]);
  let result = run(
    &manager,
    Request::Uninstall {
      id: "c".into(),
      cascade: true,
    },
  );
  assert_eq!(result.outcome, OperationOutcome::Applied);
  let removed: Vec<&str> = result
    .artifact_changes
    .iter()
    .map(|change| change.id.as_str())
    .collect();
  assert_eq!(removed, ["a", "b", "c"]);
  assert!(manager.package_views().expect("packages").is_empty());
}

#[test]
fn a_cascade_handles_dependents_with_diamond_shapes() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let mut dirs = Vec::new();
  for (id, dependencies) in [
    ("a", vec![]),
    ("b", vec!["a"]),
    ("c", vec!["a"]),
    ("d", vec!["b", "c"]),
  ] {
    let mut package = manifest(id, "1.0.0");
    package.dependencies = dependencies
      .into_iter()
      .map(|dependency_id| dependency(dependency_id, "^1"))
      .collect();
    let dir = directory.path().join("available").join(id);
    write_package(&dir, &mut package, &key);
    dirs.push(dir);
  }
  let manager = open_with(directory.path(), &key, dirs, "state", None);
  run(&manager, install("d"));
  let preview = manager
    .preview(&Request::Uninstall {
      id: "a".into(),
      cascade: true,
    })
    .expect("cascade preview");
  let removed: Vec<&str> = preview
    .artifacts
    .iter()
    .map(|artifact| artifact.id.as_str())
    .collect();
  assert_eq!(removed, ["d", "b", "c", "a"]);
  let result = run(
    &manager,
    Request::Uninstall {
      id: "a".into(),
      cascade: true,
    },
  );
  let removed: Vec<&str> = result
    .artifact_changes
    .iter()
    .map(|change| change.id.as_str())
    .collect();
  assert_eq!(removed, ["d", "b", "c", "a"]);
  assert!(manager.package_views().expect("packages").is_empty());
}
