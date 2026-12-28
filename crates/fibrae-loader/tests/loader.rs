//! Loader behavior tests at the public seam: real multi-plugin cdylib fixture,
//! built-in providers, and local signed packages.

#![expect(clippy::expect_used, reason = "test assertions use expect")]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use fibrae_abi::{AbiDescriptor, ArtifactId, GenericValue};
use fibrae_artifacts::{ArtifactHost, TrustPolicy as HostTrustPolicy};
use fibrae_config::{
  AdditionalFields, FieldSchema, NodeKind, PluginId, PluginSchema, UpdateMode,
  Value, ValueSchema,
};
use fibrae_distribution::{
  Manifest, Metadata, Payload, PluginManifest, SCHEMA_VERSION, TrustPolicy,
  digest_bytes, generate_signing_key, read_local_package, sign_manifest, trusted_key_from_pkcs8,
  verify_local_package,
};
use fibrae_loader::{
  BuiltinArtifact, BuiltinPlugin, DynamicArtifactRegistration, EffectiveConfigurations, Loader,
  LoaderConfig, PluginAction, PluginConfigInput, PluginStatus, Provider,
  ProviderError, ProviderHost, ProviderId, ProviderInstance, ProviderObservation, ProviderSource,
};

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
    target_dir.join(&profile).join("libfibrae_artifacts_test_fixture.so"),
    target_dir.join(&profile).join("deps").join("libfibrae_artifacts_test_fixture.so"),
    target_dir.join(&profile).join("libfibrae_artifacts_test_fixture.dylib"),
    target_dir.join(&profile).join("deps").join("libfibrae_artifacts_test_fixture.dylib"),
    target_dir.join(&profile).join("fibrae_artifacts_test_fixture.dll"),
    target_dir.join(&profile).join("deps").join("fibrae_artifacts_test_fixture.dll"),
  ];
  candidates
    .into_iter()
    .find(|path| path.exists())
    .unwrap_or_else(|| {
      panic!("artifact fixture not built; run `cargo build -p fibrae-artifacts-test-fixture`")
    })
}

fn good_abi() -> AbiDescriptor {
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

fn plugin_manifest(
  id: &str,
  node_kind: NodeKind,
  provider_entry: &str,
  update_mode: UpdateMode,
) -> PluginManifest {
  PluginManifest {
    id: PluginId::parse(id).expect("valid plugin ID"),
    node_kind,
    provider_entry: provider_entry.into(),
    schema: behavior_schema(),
    dependencies: Vec::new(),
    conflicts: Vec::new(),
    update_mode,
  }
}

fn manifest(id: &str, version: &str, plugins: Vec<PluginManifest>) -> Manifest {
  Manifest {
    schema_version: SCHEMA_VERSION,
    id: id.into(),
    version: version.parse().expect("version"),
    abi: good_abi(),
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

struct PackageFixture {
  key: Vec<u8>,
  directory: PathBuf,
}

fn write_package(directory: &Path, manifest: &mut Manifest) -> PackageFixture {
  fs::create_dir_all(directory).expect("package dir");
  let payload = fs::read(fixture_path()).expect("fixture bytes");
  manifest.payload.digest = digest_bytes(&payload);
  manifest.payload.size = payload.len() as u64;
  fs::write(directory.join("payload.so"), &payload).expect("payload");
  let manifest_bytes = serde_json::to_vec_pretty(manifest).expect("manifest json");
  fs::write(directory.join("manifest.json"), &manifest_bytes).expect("manifest");
  let key = generate_signing_key().expect("key");
  fs::write(
    directory.join("manifest.sig"),
    sign_manifest(&manifest_bytes, &key).expect("sign"),
  )
  .expect("sig");
  PackageFixture {
    key,
    directory: directory.to_path_buf(),
  }
}

fn registration(directory: &Path, key: &[u8]) -> DynamicArtifactRegistration {
  let package = read_local_package(directory).expect("read package");
  let policy = TrustPolicy::signed(vec![
    trusted_key_from_pkcs8(key, Some("test".into())).expect("trusted key"),
  ]);
  let report = verify_local_package(&package, &policy).expect("verify");
  assert!(report.allowed(), "package allowed: {:?}", report.reasons);
  DynamicArtifactRegistration {
    manifest: package.manifest,
    payload_path: directory.join("payload.so"),
    source: fibrae_artifacts::ArtifactSource {
      path: Some(directory.join("payload.so")),
      digest: Some(report.payload_digest),
      user_authorized: false,
    },
  }
}

fn host() -> Arc<ArtifactHost> {
  Arc::new(ArtifactHost::new(HostTrustPolicy::local_same_user()))
}

fn loader_with_host(host: Arc<ArtifactHost>) -> Loader {
  Loader::new(LoaderConfig {
    host,
    kernel: None,
    builtins: Vec::new(),
  })
}

fn plugin(id: &str) -> PluginId {
  PluginId::parse(id).expect("valid plugin ID")
}

fn value_mapping(pairs: Vec<(&str, GenericValue)>) -> GenericValue {
  GenericValue::Mapping(
    pairs
      .into_iter()
      .map(|(key, value)| (key.to_owned(), value))
      .collect(),
  )
}

fn singleton_config(label: &str) -> GenericValue {
  value_mapping(vec![
    ("label", GenericValue::String(label.to_owned())),
    ("enabled", GenericValue::Bool(true)),
  ])
}

fn configurations(entries: Vec<(&str, GenericValue)>) -> EffectiveConfigurations {
  entries
    .into_iter()
    .map(|(id, value)| (plugin(id), PluginConfigInput::Value(value)))
    .collect()
}

// --- built-in provider for tests ---------------------------------------

struct RecordingProvider {
  name: String,
  loaded: Arc<AtomicUsize>,
  events: Arc<Mutex<Vec<String>>>,
}

impl Provider for RecordingProvider {
  fn load(
    &self,
    config: GenericValue,
    _host: &ProviderHost,
  ) -> Result<Box<dyn ProviderInstance>, ProviderError> {
    self.loaded.fetch_add(1, Ordering::SeqCst);
    self
      .events
      .lock()
      .expect("events lock")
      .push(format!("load:{}", self.name));
    Ok(Box::new(RecordingInstance {
      name: self.name.clone(),
      config,
      events: Arc::clone(&self.events),
    }))
  }
}

struct RecordingInstance {
  name: String,
  config: GenericValue,
  events: Arc<Mutex<Vec<String>>>,
}

impl ProviderInstance for RecordingInstance {
  fn configure(&mut self, config: GenericValue) -> Result<(), ProviderError> {
    self.config = config;
    self
      .events
      .lock()
      .expect("events lock")
      .push(format!("configure:{}", self.name));
    Ok(())
  }

  fn reload(&mut self, config: GenericValue) -> Result<(), ProviderError> {
    self.config = config;
    self
      .events
      .lock()
      .expect("events lock")
      .push(format!("reload:{}", self.name));
    Ok(())
  }

  fn observe(&mut self) -> ProviderObservation {
    ProviderObservation {
      state: "ready".to_owned(),
      new_ready: true,
      old_ready: true,
      failed: false,
      restart_required: false,
      recovery_required: false,
    }
  }

  fn release(&mut self) -> Result<(), ProviderError> {
    self
      .events
      .lock()
      .expect("events lock")
      .push(format!("release:{}", self.name));
    Ok(())
  }
}

fn builtin_plugin(id: &str, node_kind: NodeKind, update_mode: UpdateMode) -> (BuiltinPlugin, Arc<AtomicUsize>, Arc<Mutex<Vec<String>>>) {
  let loaded = Arc::new(AtomicUsize::new(0));
  let events = Arc::new(Mutex::new(Vec::new()));
  let plugin = BuiltinPlugin {
    id: plugin(id),
    node_kind,
    schema: behavior_schema(),
    dependencies: Vec::new(),
    conflicts: Vec::new(),
    update_mode,
    provider: Arc::new(RecordingProvider {
      name: id.to_owned(),
      loaded: Arc::clone(&loaded),
      events: Arc::clone(&events),
    }),
  };
  (plugin, loaded, events)
}

// --- tests --------------------------------------------------------------

#[test]
fn a_sole_builtin_candidate_becomes_effective_and_loads() {
  let (builtin, loaded, events) = builtin_plugin("demo.alpha", NodeKind::Singleton, UpdateMode::InPlace);
  let mut loader = Loader::new(LoaderConfig {
    host: host(),
    kernel: None,
    builtins: vec![BuiltinArtifact {
      id: ArtifactId::new("demo").expect("id"),
      version: "1.0.0".parse().expect("version"),
      plugins: vec![builtin],
    }],
  });
  let id = plugin("demo.alpha");
  assert_eq!(
    loader.effective_provider(&id),
    Some(ProviderId::builtin(ArtifactId::new("demo").expect("id"), id.clone()))
  );
  let report = loader.reconcile(&configurations(vec![("demo.alpha", singleton_config("one"))]));
  let outcome = report.outcome(&id).expect("outcome");
  assert_eq!(outcome.action, PluginAction::Loaded);
  assert_eq!(outcome.status, PluginStatus::Loaded);
  assert_eq!(loaded.load(Ordering::SeqCst), 1);
  assert_eq!(*events.lock().expect("events"), vec!["load:demo.alpha"]);
  let views = loader.plugin_views();
  assert_eq!(views.len(), 1);
  assert_eq!(views[0].status, PluginStatus::Loaded);
  assert_eq!(views[0].update_mode, Some(UpdateMode::InPlace));
  assert_eq!(views[0].effective_provider, Some(ProviderId::builtin(ArtifactId::new("demo").expect("id"), id)));
}

#[test]
fn a_dynamic_multi_plugin_artifact_loads_all_three_providers() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = manifest(
    "demo",
    "1.0.0",
    vec![
      plugin_manifest("demo.alpha", NodeKind::Singleton, "fibrae_provider_v1_alpha", UpdateMode::Reload),
      plugin_manifest("demo.beta", NodeKind::Dictionary, "fibrae_provider_v1_beta", UpdateMode::Reload),
      plugin_manifest("demo.gamma", NodeKind::Array, "fibrae_provider_v1_gamma", UpdateMode::Reload),
    ],
  );
  let package = write_package(dir.path(), &mut manifest);
  let registration = registration(&package.directory, &package.key);
  let host = host();
  let mut loader = loader_with_host(Arc::clone(&host));
  assert!(loader.register_dynamic_artifact(registration).is_empty());
  let configs = configurations(vec![
    ("demo.alpha", singleton_config("one")),
    (
      "demo.beta",
      GenericValue::Mapping(vec![
        ("left".to_owned(), singleton_config("left")),
        ("right".to_owned(), singleton_config("right")),
      ]),
    ),
    (
      "demo.gamma",
      GenericValue::Sequence(vec![singleton_config("first"), singleton_config("second")]),
    ),
  ]);
  let report = loader.reconcile(&configs);
  for id in ["demo.alpha", "demo.beta", "demo.gamma"] {
    let outcome = report.outcome(&plugin(id)).expect("outcome");
    assert_eq!(outcome.status, PluginStatus::Loaded, "{id}: {outcome:?}");
  }
  assert_eq!(host.handles(&ArtifactId::new("demo").expect("id")), 1);
  let artifacts = loader.artifacts();
  assert_eq!(artifacts.len(), 1);
  assert_eq!(artifacts[0].source, ProviderSource::Dynamic);
  // One loaded artifact code handle, shared by its three loaded providers.
  assert_eq!(artifacts[0].code_handles, 1);
  assert!(artifacts[0].loaded);
}
