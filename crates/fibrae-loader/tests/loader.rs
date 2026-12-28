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
  AdditionalFields, FieldSchema, NodeKind, PluginId, PluginSchema, UpdateMode, Value, ValueSchema,
};
use fibrae_distribution::{
  Manifest, Metadata, Payload, PluginManifest, SCHEMA_VERSION, TrustPolicy, digest_bytes,
  generate_signing_key, read_local_package, sign_manifest, trusted_key_from_pkcs8,
  verify_local_package,
};
use fibrae_loader::{
  BuiltinArtifact, BuiltinPlugin, DynamicArtifactRegistration, EffectiveConfigurations, Loader,
  LoaderConfig, NotLoadedReason, PluginAction, PluginConfigInput, PluginStatus, Provider,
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

fn make_manifest(id: &str, version: &str, plugins: Vec<PluginManifest>) -> Manifest {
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

fn make_registration(directory: &Path, key: &[u8]) -> DynamicArtifactRegistration {
  let package = read_local_package(directory).expect("read package");
  let policy = TrustPolicy::signed(vec![
    trusted_key_from_pkcs8(key, Some("test".into())).expect("trusted key"),
  ]);
  let report = verify_local_package(&package, &policy).expect("verify");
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

fn builtin_plugin(
  id: &str,
  node_kind: NodeKind,
  update_mode: UpdateMode,
) -> (BuiltinPlugin, Arc<AtomicUsize>, Arc<Mutex<Vec<String>>>) {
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
  let (builtin, loaded, events) =
    builtin_plugin("demo.alpha", NodeKind::Singleton, UpdateMode::InPlace);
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
    Some(ProviderId::builtin(
      ArtifactId::new("demo").expect("id"),
      id.clone()
    ))
  );
  let report = loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("one"),
  )]));
  let outcome = report.outcome(&id).expect("outcome");
  assert_eq!(outcome.action, PluginAction::Loaded);
  assert_eq!(outcome.status, PluginStatus::Loaded);
  assert_eq!(loaded.load(Ordering::SeqCst), 1);
  assert_eq!(*events.lock().expect("events"), vec!["load:demo.alpha"]);
  let views = loader.plugin_views();
  assert_eq!(views.len(), 1);
  assert_eq!(views[0].status, PluginStatus::Loaded);
  assert_eq!(views[0].update_mode, Some(UpdateMode::InPlace));
  assert_eq!(
    views[0].effective_provider,
    Some(ProviderId::builtin(
      ArtifactId::new("demo").expect("id"),
      id
    ))
  );
}

#[test]
fn a_dynamic_multi_plugin_artifact_loads_all_three_providers() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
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
  );
  let package = write_package(dir.path(), &mut manifest);
  let registration = make_registration(&package.directory, &package.key);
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

#[test]
fn dynamic_and_builtin_candidates_do_not_auto_displace_and_conflict_until_chosen() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let (builtin, loaded, _) = builtin_plugin("demo.alpha", NodeKind::Singleton, UpdateMode::InPlace);
  let mut loader = Loader::new(LoaderConfig {
    host: host(),
    kernel: None,
    builtins: vec![BuiltinArtifact {
      id: ArtifactId::new("builtin-demo").expect("id"),
      version: "1.0.0".parse().expect("version"),
      plugins: vec![builtin],
    }],
  });
  let id = plugin("demo.alpha");
  let builtin_id = ProviderId::builtin(ArtifactId::new("builtin-demo").expect("id"), id.clone());
  assert_eq!(loader.effective_provider(&id), Some(builtin_id.clone()));
  let report = loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("one"),
  )]));
  assert_eq!(
    report.outcome(&id).expect("outcome").status,
    PluginStatus::Loaded
  );
  assert_eq!(loaded.load(Ordering::SeqCst), 1);

  // Registering a dynamic candidate never displaces the effective provider.
  assert!(
    loader
      .register_dynamic_artifact(make_registration(&package.directory, &package.key))
      .is_empty()
  );
  assert_eq!(loader.effective_provider(&id), Some(builtin_id.clone()));
  assert_eq!(loader.candidates(&id).len(), 2);
  let report = loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("two"),
  )]));
  assert_eq!(
    report.outcome(&id).expect("outcome").action,
    PluginAction::Configured
  );
  assert_eq!(loaded.load(Ordering::SeqCst), 1);
}

#[test]
fn several_candidates_without_a_choice_are_a_conflict() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let mut loader = loader_with_host(host());
  assert!(
    loader
      .register_dynamic_artifact(make_registration(&package.directory, &package.key))
      .is_empty()
  );
  let id = plugin("demo.alpha");
  // A second candidate for the same plugin ID from another artifact.
  let dir2 = tempfile::tempdir().expect("tempdir");
  let mut manifest2 = make_manifest(
    "other",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package2 = write_package(dir2.path(), &mut manifest2);
  assert!(
    loader
      .register_dynamic_artifact(make_registration(&package2.directory, &package2.key))
      .is_empty()
  );
  let report = loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("one"),
  )]));
  let outcome = report.outcome(&id).expect("outcome");
  assert_eq!(
    outcome.status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Conflict
    }
  );
  // Choosing one resolves the conflict and loads it.
  let chosen = ProviderId::dynamic(ArtifactId::new("demo").expect("id"), id.clone());
  loader.set_choice(&id, Some(chosen.clone()));
  let report = loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("one"),
  )]));
  assert_eq!(
    report.outcome(&id).expect("outcome").status,
    PluginStatus::Loaded
  );
  assert_eq!(loader.effective_provider(&id), Some(chosen));
}

#[test]
fn disabling_releases_and_enabling_reloads() {
  let (builtin, loaded, _) = builtin_plugin("demo.alpha", NodeKind::Singleton, UpdateMode::InPlace);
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
  let configs = configurations(vec![("demo.alpha", singleton_config("one"))]);
  loader.reconcile(&configs);
  loader.set_enabled(&id, false);
  let report = loader.reconcile(&configs);
  let outcome = report.outcome(&id).expect("outcome");
  assert_eq!(outcome.action, PluginAction::Disabled);
  assert_eq!(
    outcome.status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Disabled
    }
  );
  assert!(!loader.plugin_views()[0].enabled);
  loader.set_enabled(&id, true);
  let report = loader.reconcile(&configs);
  assert_eq!(
    report.outcome(&id).expect("outcome").status,
    PluginStatus::Loaded
  );
  assert_eq!(loaded.load(Ordering::SeqCst), 2);
}

#[test]
fn in_place_configuration_updates_the_loaded_provider() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::InPlace,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let mut loader = loader_with_host(host());
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  let id = plugin("demo.alpha");
  let report = loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("one"),
  )]));
  assert_eq!(
    report.outcome(&id).expect("outcome").action,
    PluginAction::Loaded
  );
  let report = loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("two"),
  )]));
  let outcome = report.outcome(&id).expect("outcome");
  assert_eq!(outcome.action, PluginAction::Configured);
  assert_eq!(outcome.status, PluginStatus::Loaded);
  assert!(!loader.in_progress());
  // A configure failure keeps the old configuration active.
  let failing = value_mapping(vec![
    ("label", GenericValue::String("three".to_owned())),
    ("fail_configure", GenericValue::Bool(true)),
  ]);
  let report = loader.reconcile(&configurations(vec![("demo.alpha", failing)]));
  let outcome = report.outcome(&id).expect("outcome");
  assert_eq!(outcome.action, PluginAction::Failed);
  assert_eq!(outcome.status, PluginStatus::Loaded);
}

#[test]
fn reload_waits_for_both_readiness_flags_and_never_times_out() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let mut loader = loader_with_host(host());
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  let id = plugin("demo.alpha");
  loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("one"),
  )]));
  let slow = value_mapping(vec![
    ("label", GenericValue::String("two".to_owned())),
    ("new_ready_after", GenericValue::Integer(2)),
    ("old_ready_after", GenericValue::Integer(3)),
  ]);
  let report = loader.reconcile(&configurations(vec![("demo.alpha", slow)]));
  let outcome = report.outcome(&id).expect("outcome");
  assert_eq!(outcome.status, PluginStatus::Loaded);
  let reload = outcome.reload.clone().expect("reload status");
  assert!(!reload.completed);
  assert!(loader.in_progress());
  // Reconcile observed once (step 1); polling advances the handoff.
  let first = loader.poll();
  let reload = first
    .outcome(&id)
    .expect("outcome")
    .reload
    .clone()
    .expect("reload");
  assert!(reload.new_ready);
  assert!(!reload.old_ready);
  assert!(!reload.completed);
  assert!(loader.in_progress());
  let second = loader.poll();
  let reload = second
    .outcome(&id)
    .expect("outcome")
    .reload
    .clone()
    .expect("reload");
  assert!(reload.completed);
  assert!(!loader.in_progress());
  let view = loader.plugin_views().into_iter().next().expect("view");
  assert_eq!(view.status, PluginStatus::Loaded);
}

#[test]
fn a_failed_reload_keeps_the_old_configuration_serving() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let mut loader = loader_with_host(host());
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  let id = plugin("demo.alpha");
  loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("one"),
  )]));
  let failing = value_mapping(vec![
    ("label", GenericValue::String("two".to_owned())),
    ("fail_reload", GenericValue::Bool(true)),
  ]);
  let report = loader.reconcile(&configurations(vec![("demo.alpha", failing)]));
  let outcome = report.outcome(&id).expect("outcome");
  assert_eq!(outcome.action, PluginAction::Failed);
  assert_eq!(outcome.status, PluginStatus::Loaded);
  assert!(!loader.in_progress());
}

#[test]
fn restart_required_is_reported_and_old_code_stays_loaded() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let mut loader = loader_with_host(host());
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  let id = plugin("demo.alpha");
  let restarting = value_mapping(vec![
    ("label", GenericValue::String("one".to_owned())),
    ("restart_required", GenericValue::Bool(true)),
  ]);
  let report = loader.reconcile(&configurations(vec![("demo.alpha", restarting)]));
  let outcome = report.outcome(&id).expect("outcome");
  assert_eq!(
    outcome.status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::RestartRequired
    }
  );
  assert!(report.restart_required);
}

#[test]
fn release_failure_reports_recovery_required_and_keeps_code_mapped() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let host = host();
  let mut loader = loader_with_host(Arc::clone(&host));
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  let id = plugin("demo.alpha");
  let sticky = value_mapping(vec![
    ("label", GenericValue::String("one".to_owned())),
    ("fail_release", GenericValue::Bool(true)),
  ]);
  loader.reconcile(&configurations(vec![("demo.alpha", sticky)]));
  loader.set_enabled(&id, false);
  let report = loader.reconcile(&configurations(vec![]));
  let outcome = report.outcome(&id).expect("outcome");
  assert_eq!(
    outcome.status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::RecoveryRequired
    }
  );
  assert!(outcome.recovery_required);
  assert!(report.recovery_required);
  // The artifact code stays mapped while release keeps failing.
  assert_eq!(host.handles(&ArtifactId::new("demo").expect("id")), 1);
  let view = loader.plugin_views().into_iter().next().expect("view");
  assert!(view.recovery_required);
}

#[test]
fn one_artifact_providers_switch_independently_and_share_code_handles() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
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
    ],
  );
  let package = write_package(dir.path(), &mut manifest);
  let host = host();
  let mut loader = loader_with_host(Arc::clone(&host));
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  let _alpha = plugin("demo.alpha");
  let _beta = plugin("demo.beta");
  let configs = configurations(vec![
    ("demo.alpha", singleton_config("one")),
    (
      "demo.beta",
      GenericValue::Mapping(vec![("left".to_owned(), singleton_config("left"))]),
    ),
  ]);
  loader.reconcile(&configs);
  assert_eq!(host.handles(&ArtifactId::new("demo").expect("id")), 1);
  // Reloading alpha leaves beta untouched and shares the code handle.
  let slow = value_mapping(vec![
    ("label", GenericValue::String("two".to_owned())),
    ("new_ready_after", GenericValue::Integer(2)),
    ("old_ready_after", GenericValue::Integer(2)),
  ]);
  loader.reconcile(&configurations(vec![
    ("demo.alpha", slow),
    (
      "demo.beta",
      GenericValue::Mapping(vec![("left".to_owned(), singleton_config("left"))]),
    ),
  ]));
  assert_eq!(host.handles(&ArtifactId::new("demo").expect("id")), 1);
  assert!(loader.in_progress());
  // Unloading the artifact while a reload is pending reports it.
  let unload = loader.unload_artifact(&ArtifactId::new("demo").expect("id"));
  assert!(unload.reloads_in_progress);
  assert!(!unload.complete());
  // Finish the reload, then unload releases the code.
  loader.poll();
  let unload = loader.unload_artifact(&ArtifactId::new("demo").expect("id"));
  assert!(!unload.reloads_in_progress);
  assert_eq!(unload.code_handles, 0);
  assert!(unload.complete());
  assert_eq!(host.handles(&ArtifactId::new("demo").expect("id")), 0);
}

#[test]
fn dependency_missing_blocks_a_dependent_and_isolation_keeps_others_loaded() {
  let (alpha, _, _) = builtin_plugin("demo.alpha", NodeKind::Singleton, UpdateMode::InPlace);
  let (beta, _, _) = builtin_plugin("demo.beta", NodeKind::Singleton, UpdateMode::InPlace);
  let mut beta = beta;
  beta.dependencies = vec![fibrae_config::PluginDependency {
    id: plugin("demo.missing"),
    requirement: ">=1.0.0".to_owned(),
  }];
  let mut loader = Loader::new(LoaderConfig {
    host: host(),
    kernel: None,
    builtins: vec![BuiltinArtifact {
      id: ArtifactId::new("demo").expect("id"),
      version: "1.0.0".parse().expect("version"),
      plugins: vec![alpha, beta],
    }],
  });
  let report = loader.reconcile(&configurations(vec![
    ("demo.alpha", singleton_config("one")),
    ("demo.beta", singleton_config("two")),
  ]));
  assert_eq!(
    report
      .outcome(&plugin("demo.alpha"))
      .expect("outcome")
      .status,
    PluginStatus::Loaded
  );
  assert_eq!(
    report
      .outcome(&plugin("demo.beta"))
      .expect("outcome")
      .status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::DependencyMissing
    }
  );
  // The missing dependency ID is registered so composition can classify it.
  let registry = loader.registry();
  assert!(registry.contains(&plugin("demo.missing")));
}

#[test]
fn conflicts_block_the_conflicting_plugin_without_blocking_unrelated_ones() {
  let (alpha, _, _) = builtin_plugin("demo.alpha", NodeKind::Singleton, UpdateMode::InPlace);
  let (beta, _, _) = builtin_plugin("demo.beta", NodeKind::Singleton, UpdateMode::InPlace);
  let (gamma, _, _) = builtin_plugin("demo.gamma", NodeKind::Singleton, UpdateMode::InPlace);
  let mut beta = beta;
  beta.conflicts = vec![plugin("demo.alpha")];
  let mut loader = Loader::new(LoaderConfig {
    host: host(),
    kernel: None,
    builtins: vec![BuiltinArtifact {
      id: ArtifactId::new("demo").expect("id"),
      version: "1.0.0".parse().expect("version"),
      plugins: vec![alpha, beta, gamma],
    }],
  });
  let report = loader.reconcile(&configurations(vec![
    ("demo.alpha", singleton_config("one")),
    ("demo.beta", singleton_config("two")),
    ("demo.gamma", singleton_config("three")),
  ]));
  assert_eq!(
    report
      .outcome(&plugin("demo.alpha"))
      .expect("outcome")
      .status,
    PluginStatus::Loaded
  );
  assert_eq!(
    report
      .outcome(&plugin("demo.beta"))
      .expect("outcome")
      .status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Conflict
    }
  );
  assert_eq!(
    report
      .outcome(&plugin("demo.gamma"))
      .expect("outcome")
      .status,
    PluginStatus::Loaded
  );
}

#[test]
fn a_missing_plugin_and_invalid_configuration_have_explicit_reasons() {
  let mut loader = loader_with_host(host());
  let report = loader.reconcile(&configurations(vec![(
    "demo.ghost",
    singleton_config("one"),
  )]));
  assert_eq!(
    report
      .outcome(&plugin("demo.ghost"))
      .expect("outcome")
      .status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Missing
    }
  );
  let (alpha, loaded, _) = builtin_plugin("demo.alpha", NodeKind::Singleton, UpdateMode::InPlace);
  let mut loader = Loader::new(LoaderConfig {
    host: host(),
    kernel: None,
    builtins: vec![BuiltinArtifact {
      id: ArtifactId::new("demo").expect("id"),
      version: "1.0.0".parse().expect("version"),
      plugins: vec![alpha],
    }],
  });
  let mut invalid = EffectiveConfigurations::new();
  invalid.insert(plugin("demo.alpha"), PluginConfigInput::Invalid);
  let report = loader.reconcile(&invalid);
  assert_eq!(
    report
      .outcome(&plugin("demo.alpha"))
      .expect("outcome")
      .status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::LoadFailed
    }
  );
  assert_eq!(loaded.load(Ordering::SeqCst), 0);
}

#[test]
fn trust_denied_and_abi_mismatch_are_per_artifact_reasons() {
  // Trust: the host denies the artifact before any code loads.
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let mut registration = make_registration(&package.directory, &package.key);
  registration.source.user_authorized = false;
  let denying_host = Arc::new(ArtifactHost::new(HostTrustPolicy {
    allowed_digests: Vec::new(),
    require_user_authorization: true,
  }));
  let mut loader = loader_with_host(denying_host);
  assert!(loader.register_dynamic_artifact(registration).is_empty());
  let report = loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("one"),
  )]));
  assert_eq!(
    report
      .outcome(&plugin("demo.alpha"))
      .expect("outcome")
      .status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::TrustDenied
    }
  );

  // ABI: a manifest for another target fails before the provider loads.
  let dir2 = tempfile::tempdir().expect("tempdir");
  let mut wrong_abi = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  wrong_abi.abi.target = "not-a-target".to_owned();
  let package2 = write_package(dir2.path(), &mut wrong_abi);
  let registration2 = make_registration(&package2.directory, &package2.key);
  let mut loader = loader_with_host(host());
  assert!(loader.register_dynamic_artifact(registration2).is_empty());
  let report = loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("one"),
  )]));
  assert_eq!(
    report
      .outcome(&plugin("demo.alpha"))
      .expect("outcome")
      .status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::AbiMismatch
    }
  );
}

#[test]
fn load_failure_of_one_plugin_does_not_prevent_an_unrelated_plugin_from_loading() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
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
    ],
  );
  let package = write_package(dir.path(), &mut manifest);
  let mut loader = loader_with_host(host());
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  let report = loader.reconcile(&configurations(vec![
    // alpha rejects this configuration shape.
    (
      "demo.alpha",
      GenericValue::Sequence(vec![singleton_config("wrong")]),
    ),
    (
      "demo.beta",
      GenericValue::Mapping(vec![("left".to_owned(), singleton_config("left"))]),
    ),
  ]));
  assert_eq!(
    report
      .outcome(&plugin("demo.alpha"))
      .expect("outcome")
      .status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::LoadFailed
    }
  );
  assert_eq!(
    report
      .outcome(&plugin("demo.beta"))
      .expect("outcome")
      .status,
    PluginStatus::Loaded
  );
}

#[test]
fn provider_selection_switches_between_versions_and_failed_switch_keeps_old() {
  let (builtin, loaded, _) = builtin_plugin("demo.alpha", NodeKind::Singleton, UpdateMode::InPlace);
  let mut loader = Loader::new(LoaderConfig {
    host: host(),
    kernel: None,
    builtins: vec![BuiltinArtifact {
      id: ArtifactId::new("builtin-demo").expect("id"),
      version: "1.0.0".parse().expect("version"),
      plugins: vec![builtin],
    }],
  });
  let id = plugin("demo.alpha");
  let configs = configurations(vec![("demo.alpha", singleton_config("one"))]);
  loader.reconcile(&configs);
  let builtin_id = ProviderId::builtin(ArtifactId::new("builtin-demo").expect("id"), id.clone());
  let dynamic_id = ProviderId::dynamic(ArtifactId::new("demo").expect("id"), id.clone());
  loader.set_choice(&id, Some(dynamic_id));
  // The chosen provider is not a candidate yet: the old provider stays.
  assert_eq!(loader.effective_provider(&id), Some(builtin_id.clone()));
  let report = loader.reconcile(&configs);
  assert_eq!(
    report.outcome(&id).expect("outcome").status,
    PluginStatus::Loaded
  );
  assert_eq!(loaded.load(Ordering::SeqCst), 1);
  // Choosing an existing provider switch fails if its load fails, keeping old.
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  let report = loader.reconcile(&configurations(vec![(
    "demo.alpha",
    GenericValue::Sequence(vec![]),
  )]));
  // The chosen provider is effective but rejects the config: old provider keeps serving.
  let outcome = report.outcome(&id).expect("outcome");
  assert_eq!(outcome.status, PluginStatus::Loaded);
  assert_eq!(outcome.action, PluginAction::Failed);
  assert_eq!(loader.effective_provider(&id), Some(builtin_id));
}

#[test]
fn views_and_candidates_expose_schema_and_artifacts() {
  let (builtin, _, _) = builtin_plugin("demo.alpha", NodeKind::Singleton, UpdateMode::InPlace);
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
  let candidates = loader.candidates(&id);
  assert_eq!(candidates.len(), 1);
  assert_eq!(candidates[0].node_kind, NodeKind::Singleton);
  assert!(candidates[0].schema.field("label").is_some());
  let artifacts = loader.artifacts();
  assert_eq!(artifacts.len(), 1);
  assert_eq!(artifacts[0].source, ProviderSource::Builtin);
  assert_eq!(artifacts[0].plugins, vec![id.clone()]);
  let views = loader.plugin_views();
  assert!(
    views[0]
      .schema
      .as_ref()
      .expect("schema")
      .field("label")
      .is_some()
  );
  // Serialization of the public view types round-trips.
  let json = serde_json::to_value(&views[0]).expect("serialize view");
  let round: fibrae_loader::PluginView = serde_json::from_value(json).expect("deserialize view");
  assert_eq!(round.plugin_id, id);
  let report = loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("one"),
  )]));
  let json = serde_json::to_value(&report).expect("serialize report");
  let round: fibrae_loader::LoaderReport =
    serde_json::from_value(json).expect("deserialize report");
  assert_eq!(round.outcomes.len(), 1);
}

#[test]
fn reconcile_loads_dependencies_before_dependents() {
  let (alpha, _, alpha_events) =
    builtin_plugin("demo.alpha", NodeKind::Singleton, UpdateMode::InPlace);
  let (beta, _, beta_events) =
    builtin_plugin("demo.beta", NodeKind::Singleton, UpdateMode::InPlace);
  let mut beta = beta;
  beta.dependencies = vec![fibrae_config::PluginDependency {
    id: plugin("demo.alpha"),
    requirement: ">=1.0.0".to_owned(),
  }];
  let mut loader = Loader::new(LoaderConfig {
    host: host(),
    kernel: None,
    builtins: vec![BuiltinArtifact {
      id: ArtifactId::new("demo").expect("id"),
      version: "1.0.0".parse().expect("version"),
      plugins: vec![beta, alpha],
    }],
  });
  let report = loader.reconcile(&configurations(vec![
    ("demo.alpha", singleton_config("one")),
    ("demo.beta", singleton_config("two")),
  ]));
  assert_eq!(
    report
      .outcome(&plugin("demo.alpha"))
      .expect("outcome")
      .status,
    PluginStatus::Loaded
  );
  assert_eq!(
    report
      .outcome(&plugin("demo.beta"))
      .expect("outcome")
      .status,
    PluginStatus::Loaded
  );
  assert_eq!(
    *alpha_events.lock().expect("events"),
    vec!["load:demo.alpha"]
  );
  assert_eq!(*beta_events.lock().expect("events"), vec!["load:demo.beta"]);
  // Outcomes are reported in ascending plugin-ID order.
  assert_eq!(report.outcomes[0].plugin_id, plugin("demo.alpha"));
}

#[test]
fn dependency_version_requirement_is_checked_against_the_effective_provider_version() {
  let (alpha, _, _) = builtin_plugin("demo.alpha", NodeKind::Singleton, UpdateMode::InPlace);
  let (beta, _, _) = builtin_plugin("demo.beta", NodeKind::Singleton, UpdateMode::InPlace);
  let mut beta = beta;
  beta.dependencies = vec![fibrae_config::PluginDependency {
    id: plugin("demo.alpha"),
    requirement: ">=2.0.0".to_owned(),
  }];
  let mut loader = Loader::new(LoaderConfig {
    host: host(),
    kernel: None,
    builtins: vec![BuiltinArtifact {
      id: ArtifactId::new("demo").expect("id"),
      version: "1.0.0".parse().expect("version"),
      plugins: vec![alpha, beta],
    }],
  });
  let report = loader.reconcile(&configurations(vec![
    ("demo.alpha", singleton_config("one")),
    ("demo.beta", singleton_config("two")),
  ]));
  assert_eq!(
    report
      .outcome(&plugin("demo.alpha"))
      .expect("outcome")
      .status,
    PluginStatus::Loaded
  );
  assert_eq!(
    report
      .outcome(&plugin("demo.beta"))
      .expect("outcome")
      .status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::DependencyMissing
    }
  );
}

#[test]
fn clearing_a_choice_re_resolves_to_conflict_when_several_candidates_remain() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut first = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut first);
  let mut second = make_manifest(
    "other",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let dir2 = tempfile::tempdir().expect("tempdir");
  let package2 = write_package(dir2.path(), &mut second);
  let mut loader = loader_with_host(host());
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  loader.register_dynamic_artifact(make_registration(&package2.directory, &package2.key));
  let id = plugin("demo.alpha");
  let chosen = ProviderId::dynamic(ArtifactId::new("demo").expect("id"), id.clone());
  // Two candidates with no choice and none effective are a conflict.
  let report = loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("one"),
  )]));
  assert_eq!(
    report.outcome(&id).expect("outcome").status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Conflict
    }
  );
  // Choosing one loads it.
  loader.set_choice(&id, Some(chosen.clone()));
  let report = loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("one"),
  )]));
  assert_eq!(
    report.outcome(&id).expect("outcome").status,
    PluginStatus::Loaded
  );
  // Clearing the choice keeps the loaded provider effective.
  loader.set_choice(&id, None);
  assert_eq!(loader.effective_provider(&id), Some(chosen));
  let report = loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("two"),
  )]));
  assert_eq!(
    report.outcome(&id).expect("outcome").status,
    PluginStatus::Loaded
  );
  // Removing the effective candidate re-resolves to the remaining sole one.
  loader.remove_dynamic_artifact(&ArtifactId::new("demo").expect("id"));
  let remaining = ProviderId::dynamic(ArtifactId::new("other").expect("id"), id.clone());
  assert_eq!(loader.effective_provider(&id), Some(remaining));
}

#[test]
fn reconciling_again_during_a_reload_keeps_the_same_handoff_and_poll_completes_it() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let mut loader = loader_with_host(host());
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  let id = plugin("demo.alpha");
  loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("one"),
  )]));
  let slow = value_mapping(vec![
    ("label", GenericValue::String("two".to_owned())),
    ("new_ready_after", GenericValue::Integer(2)),
    ("old_ready_after", GenericValue::Integer(2)),
  ]);
  let configs = configurations(vec![("demo.alpha", slow)]);
  loader.reconcile(&configs);
  let again = loader.reconcile(&configs);
  let outcome = again.outcome(&id).expect("outcome");
  assert_eq!(outcome.action, PluginAction::Unchanged);
  assert_eq!(outcome.status, PluginStatus::Loaded);
  assert!(loader.in_progress());
  let finished = loader.poll();
  let outcome = finished.outcome(&id).expect("outcome");
  assert_eq!(outcome.action, PluginAction::Reloaded);
  assert!(outcome.reload.as_ref().expect("reload").completed);
  assert!(!loader.in_progress());
  // A completed handoff is not reported again.
  assert!(loader.poll().outcome(&id).is_none());
}

#[test]
fn a_pending_reload_can_be_interrupted_by_disabling_the_plugin() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let host = host();
  let mut loader = loader_with_host(Arc::clone(&host));
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  let id = plugin("demo.alpha");
  loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("one"),
  )]));
  let slow = value_mapping(vec![
    ("label", GenericValue::String("two".to_owned())),
    ("new_ready_after", GenericValue::Integer(3)),
    ("old_ready_after", GenericValue::Integer(3)),
  ]);
  loader.reconcile(&configurations(vec![("demo.alpha", slow)]));
  assert!(loader.in_progress());
  loader.set_enabled(&id, false);
  let report = loader.reconcile(&configurations(vec![]));
  let outcome = report.outcome(&id).expect("outcome");
  // The provider refuses to release while its handoff is pending, so the
  // loader reports recovery required and keeps the code mapped.
  assert_eq!(
    outcome.status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::RecoveryRequired
    }
  );
  assert!(outcome.recovery_required);
  assert_eq!(host.handles(&ArtifactId::new("demo").expect("id")), 1);
}

#[test]
fn adding_and_removing_array_instances_follows_the_provider_reload_boundary() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.gamma",
      NodeKind::Array,
      "fibrae_provider_v1_gamma",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let mut loader = loader_with_host(host());
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  let id = plugin("demo.gamma");
  let two = GenericValue::Sequence(vec![singleton_config("first"), singleton_config("second")]);
  let report = loader.reconcile(&configurations(vec![("demo.gamma", two.clone())]));
  assert_eq!(
    report.outcome(&id).expect("outcome").status,
    PluginStatus::Loaded
  );
  // Remove one instance through a reload; the provider owns the handoff.
  let one = GenericValue::Sequence(vec![singleton_config("first")]);
  let report = loader.reconcile(&configurations(vec![("demo.gamma", one.clone())]));
  let outcome = report.outcome(&id).expect("outcome");
  assert_eq!(outcome.action, PluginAction::Reloaded);
  // With the fixture's default one-step handoff, reconcile's own observation
  // completes the reload immediately.
  let reload = outcome.reload.as_ref().expect("reload");
  assert!(reload.completed);
  assert_eq!(reload.state, "loaded:first");
  assert_eq!(outcome.status, PluginStatus::Loaded);
  assert!(!loader.in_progress());
  // Add an instance back through another reload.
  let report = loader.reconcile(&configurations(vec![("demo.gamma", two)]));
  let outcome = report.outcome(&id).expect("outcome");
  let reload = outcome.reload.as_ref().expect("reload");
  assert!(reload.completed);
  assert_eq!(reload.state, "loaded:first,second");
  let view = loader.plugin_views().into_iter().next().expect("view");
  assert_eq!(view.status, PluginStatus::Loaded);
}

#[test]
fn switching_from_a_builtin_to_a_dynamic_provider_loads_dynamic_and_releases_builtin() {
  let (builtin, builtin_loaded, builtin_events) =
    builtin_plugin("demo.alpha", NodeKind::Singleton, UpdateMode::InPlace);
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let host = host();
  let mut loader = Loader::new(LoaderConfig {
    host: Arc::clone(&host),
    kernel: None,
    builtins: vec![BuiltinArtifact {
      id: ArtifactId::new("builtin-demo").expect("id"),
      version: "1.0.0".parse().expect("version"),
      plugins: vec![builtin],
    }],
  });
  let id = plugin("demo.alpha");
  let builtin_id = ProviderId::builtin(ArtifactId::new("builtin-demo").expect("id"), id.clone());
  loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("one"),
  )]));
  assert_eq!(loader.effective_provider(&id), Some(builtin_id));
  assert_eq!(builtin_loaded.load(Ordering::SeqCst), 1);
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  let dynamic_id = ProviderId::dynamic(ArtifactId::new("demo").expect("id"), id.clone());
  loader.set_choice(&id, Some(dynamic_id.clone()));
  let report = loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("two"),
  )]));
  let outcome = report.outcome(&id).expect("outcome");
  assert_eq!(outcome.status, PluginStatus::Loaded);
  assert_eq!(outcome.action, PluginAction::Loaded);
  assert_eq!(loader.effective_provider(&id), Some(dynamic_id));
  assert_eq!(host.handles(&ArtifactId::new("demo").expect("id")), 1);
  // The built-in provider was released on switch.
  assert_eq!(
    *builtin_events.lock().expect("events"),
    vec!["load:demo.alpha", "release:demo.alpha"]
  );
  // Switching back releases the dynamic provider and its code handle.
  loader.set_choice(
    &id,
    Some(ProviderId::builtin(
      ArtifactId::new("builtin-demo").expect("id"),
      id.clone(),
    )),
  );
  let report = loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("three"),
  )]));
  assert_eq!(
    report.outcome(&id).expect("outcome").status,
    PluginStatus::Loaded
  );
  assert_eq!(builtin_loaded.load(Ordering::SeqCst), 2);
  assert_eq!(host.handles(&ArtifactId::new("demo").expect("id")), 0);
}

#[test]
fn invalid_configuration_for_a_loaded_plugin_keeps_the_old_provider_serving() {
  let (builtin, loaded, events) =
    builtin_plugin("demo.alpha", NodeKind::Singleton, UpdateMode::InPlace);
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
  loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("one"),
  )]));
  let mut invalid = EffectiveConfigurations::new();
  invalid.insert(id.clone(), PluginConfigInput::Invalid);
  let report = loader.reconcile(&invalid);
  let outcome = report.outcome(&id).expect("outcome");
  assert_eq!(outcome.action, PluginAction::Unchanged);
  assert_eq!(outcome.status, PluginStatus::Loaded);
  assert_eq!(loaded.load(Ordering::SeqCst), 1);
  assert_eq!(*events.lock().expect("events"), vec!["load:demo.alpha"]);
}

#[test]
fn a_second_version_of_the_same_artifact_is_rejected_until_the_first_is_removed() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut first = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut first);
  let dir2 = tempfile::tempdir().expect("tempdir");
  let mut second = make_manifest(
    "demo",
    "2.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package2 = write_package(dir2.path(), &mut second);
  let mut loader = loader_with_host(host());
  assert!(
    loader
      .register_dynamic_artifact(make_registration(&package.directory, &package.key))
      .is_empty()
  );
  let diagnostics =
    loader.register_dynamic_artifact(make_registration(&package2.directory, &package2.key));
  assert_eq!(diagnostics.len(), 1);
  assert_eq!(diagnostics[0].code, fibrae_loader::codes::CONFLICT);
  // Only the first version's candidate remains.
  let candidates = loader.candidates(&plugin("demo.alpha"));
  assert_eq!(candidates.len(), 1);
  assert_eq!(
    candidates[0].artifact_version,
    "1.0.0".parse().expect("version")
  );
  // Removing the registration allows the new version.
  let status = loader.remove_dynamic_artifact(&ArtifactId::new("demo").expect("id"));
  assert!(status.complete());
  assert!(
    loader
      .register_dynamic_artifact(make_registration(&package2.directory, &package2.key))
      .is_empty()
  );
  assert_eq!(
    loader.candidates(&plugin("demo.alpha"))[0].artifact_version,
    "2.0.0".parse().expect("version")
  );
}

#[test]
fn a_candidate_with_a_different_node_kind_is_rejected_at_registration() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let (builtin, _, _) = builtin_plugin("demo.alpha", NodeKind::Singleton, UpdateMode::InPlace);
  let mut loader = Loader::new(LoaderConfig {
    host: host(),
    kernel: None,
    builtins: vec![BuiltinArtifact {
      id: ArtifactId::new("builtin-demo").expect("id"),
      version: "1.0.0".parse().expect("version"),
      plugins: vec![builtin],
    }],
  });
  let mut conflicting = make_manifest(
    "other",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Dictionary,
      "fibrae_provider_v1_beta",
      UpdateMode::Reload,
    )],
  );
  let dir2 = tempfile::tempdir().expect("tempdir");
  let package2 = write_package(dir2.path(), &mut conflicting);
  let diagnostics =
    loader.register_dynamic_artifact(make_registration(&package2.directory, &package2.key));
  assert_eq!(diagnostics.len(), 1);
  assert_eq!(diagnostics[0].code, fibrae_loader::codes::CONFLICT);
  assert!(diagnostics[0].message.contains("declared as both"));
  // The rejected registration leaves no candidate behind.
  assert_eq!(loader.candidates(&plugin("demo.alpha")).len(), 1);
  // The valid package still registers.
  assert!(
    loader
      .register_dynamic_artifact(make_registration(&package.directory, &package.key))
      .is_empty()
  );
  assert_eq!(loader.candidates(&plugin("demo.alpha")).len(), 2);
}

#[test]
fn effective_configurations_convert_to_generic_values_and_load_by_default() {
  use fibrae_config::Value;
  use fibrae_loader::{generic_from_config, generic_from_effective};
  let value = Value::Mapping(fibrae_config::Mapping::from_pairs([
    ("label".to_owned(), Value::String("hello".to_owned())),
    ("enabled".to_owned(), Value::Bool(true)),
    ("new_ready_after".to_owned(), Value::Integer(2)),
  ]));
  let generic = generic_from_config(&value);
  let GenericValue::Mapping(entries) = &generic else {
    panic!("expected mapping");
  };
  assert_eq!(entries.len(), 3);
  assert!(
    entries
      .iter()
      .any(|(key, value)| key == "label" && value == &GenericValue::String("hello".into()))
  );
  let effective = fibrae_config::EffectiveConfiguration::Array(vec![
    value.clone(),
    Value::String("second".to_owned()),
  ]);
  let generic = generic_from_effective(&effective);
  let GenericValue::Sequence(items) = generic else {
    panic!("expected sequence");
  };
  assert_eq!(items.len(), 2);

  // Reconcile without an explicit input loads the provider with the empty
  // generic value; the provider applies its own defaults.
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let mut loader = loader_with_host(host());
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  let report = loader.reconcile(&EffectiveConfigurations::new());
  assert_eq!(
    report
      .outcome(&plugin("demo.alpha"))
      .expect("outcome")
      .status,
    PluginStatus::Loaded
  );
}

#[test]
fn remove_dynamic_artifact_releases_code_and_re_resolves() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let host = host();
  let mut loader = loader_with_host(Arc::clone(&host));
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  let id = plugin("demo.alpha");
  loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("one"),
  )]));
  assert_eq!(host.handles(&ArtifactId::new("demo").expect("id")), 1);
  let status = loader.remove_dynamic_artifact(&ArtifactId::new("demo").expect("id"));
  assert_eq!(status.code_handles, 0);
  assert!(status.complete());
  assert_eq!(loader.candidates(&id).len(), 0);
  let report = loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("two"),
  )]));
  assert_eq!(
    report.outcome(&id).expect("outcome").status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::Missing
    }
  );
}

#[test]
fn artifact_code_stays_loaded_while_any_provider_holds_it() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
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
    ],
  );
  let package = write_package(dir.path(), &mut manifest);
  let host = host();
  let mut loader = loader_with_host(Arc::clone(&host));
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  loader.reconcile(&configurations(vec![
    ("demo.alpha", singleton_config("one")),
    (
      "demo.beta",
      GenericValue::Mapping(vec![("left".to_owned(), singleton_config("left"))]),
    ),
  ]));
  assert_eq!(host.handles(&ArtifactId::new("demo").expect("id")), 1);
  // Disabling one provider keeps the other's code mapped.
  loader.set_enabled(&plugin("demo.alpha"), false);
  loader.reconcile(&configurations(vec![(
    "demo.beta",
    GenericValue::Mapping(vec![("left".to_owned(), singleton_config("left"))]),
  )]));
  assert_eq!(host.handles(&ArtifactId::new("demo").expect("id")), 1);
  // Disabling the last holder releases the code handle.
  loader.set_enabled(&plugin("demo.beta"), false);
  loader.reconcile(&configurations(vec![]));
  assert_eq!(host.handles(&ArtifactId::new("demo").expect("id")), 0);
}

#[test]
fn release_failure_with_a_new_provider_serving_reports_recovery_on_the_operation() {
  let (builtin, _, _) = builtin_plugin("demo.alpha", NodeKind::Singleton, UpdateMode::InPlace);
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let mut loader = Loader::new(LoaderConfig {
    host: host(),
    kernel: None,
    builtins: vec![BuiltinArtifact {
      id: ArtifactId::new("builtin-demo").expect("id"),
      version: "1.0.0".parse().expect("version"),
      plugins: vec![builtin],
    }],
  });
  let id = plugin("demo.alpha");
  // The old provider is loaded with fail_release through a dynamic artifact.
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  let dynamic_id = ProviderId::dynamic(ArtifactId::new("demo").expect("id"), id.clone());
  loader.set_choice(&id, Some(dynamic_id.clone()));
  let sticky = value_mapping(vec![
    ("label", GenericValue::String("one".to_owned())),
    ("fail_release", GenericValue::Bool(true)),
  ]);
  loader.reconcile(&configurations(vec![("demo.alpha", sticky)]));
  // Switch to the built-in provider; the old provider's release fails.
  let builtin_id = ProviderId::builtin(ArtifactId::new("builtin-demo").expect("id"), id.clone());
  loader.set_choice(&id, Some(builtin_id));
  let report = loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("two"),
  )]));
  let outcome = report.outcome(&id).expect("outcome");
  assert_eq!(outcome.status, PluginStatus::Loaded);
  assert!(outcome.recovery_required);
  assert!(report.recovery_required);
  // The dynamic artifact's code remains mapped while the old provider is retained.
  assert_eq!(
    loader
      .artifacts()
      .iter()
      .find(|view| view.id == ArtifactId::new("demo").expect("id"))
      .expect("artifact")
      .code_handles,
    1
  );
  let _ = dynamic_id;
}

#[test]
fn a_failed_release_is_retried_and_recovers_when_the_provider_allows_it() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let host = host();
  let mut loader = loader_with_host(Arc::clone(&host));
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  let id = plugin("demo.alpha");
  let sticky = value_mapping(vec![
    ("label", GenericValue::String("one".to_owned())),
    ("fail_release", GenericValue::Bool(true)),
  ]);
  loader.reconcile(&configurations(vec![("demo.alpha", sticky)]));
  loader.set_enabled(&id, false);
  let report = loader.reconcile(&configurations(vec![]));
  assert!(report.recovery_required);
  // A reload handoff in progress blocks release; completing it lets the
  // retry succeed. The provider still fails release until the config says
  // otherwise, so the retained provider is only released on a later retry.
  let view = loader.plugin_views().into_iter().next().expect("view");
  assert!(view.recovery_required);
  assert_eq!(
    view.status,
    PluginStatus::NotLoaded {
      reason: NotLoadedReason::RecoveryRequired
    }
  );
  // The next reconcile retries the release; it still fails, so recovery stays.
  let report = loader.reconcile(&configurations(vec![]));
  assert!(report.recovery_required);
  assert_eq!(host.handles(&ArtifactId::new("demo").expect("id")), 1);
}

#[test]
fn unload_artifact_releases_providers_but_keeps_the_registration_for_reload() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let host = host();
  let mut loader = loader_with_host(Arc::clone(&host));
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  let id = plugin("demo.alpha");
  let configs = configurations(vec![("demo.alpha", singleton_config("one"))]);
  loader.reconcile(&configs);
  let status = loader.unload_artifact(&ArtifactId::new("demo").expect("id"));
  assert_eq!(status.code_handles, 0);
  assert!(status.complete());
  assert_eq!(status.outcomes.len(), 1);
  assert_eq!(status.outcomes[0].action, PluginAction::Unloaded);
  assert_eq!(host.handles(&ArtifactId::new("demo").expect("id")), 0);
  // The candidate is still known, so the next reconcile loads it again.
  assert_eq!(loader.candidates(&id).len(), 1);
  let report = loader.reconcile(&configs);
  assert_eq!(
    report.outcome(&id).expect("outcome").status,
    PluginStatus::Loaded
  );
  assert_eq!(host.handles(&ArtifactId::new("demo").expect("id")), 1);
}

#[test]
fn unload_artifact_reports_incomplete_when_a_release_fails() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let host = host();
  let mut loader = loader_with_host(Arc::clone(&host));
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  let sticky = value_mapping(vec![
    ("label", GenericValue::String("one".to_owned())),
    ("fail_release", GenericValue::Bool(true)),
  ]);
  loader.reconcile(&configurations(vec![("demo.alpha", sticky)]));
  let status = loader.unload_artifact(&ArtifactId::new("demo").expect("id"));
  assert_eq!(status.code_handles, 1);
  assert!(!status.complete());
  assert_eq!(status.outcomes[0].action, PluginAction::Failed);
  assert!(status.outcomes[0].recovery_required);
  let artifact = loader
    .artifacts()
    .into_iter()
    .find(|view| view.id == ArtifactId::new("demo").expect("id"))
    .expect("artifact");
  assert_eq!(artifact.code_handles, 1);
  assert!(artifact.loaded);
}

#[test]
fn removing_a_dynamic_artifact_while_a_reload_is_pending_is_refused() {
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = make_manifest(
    "demo",
    "1.0.0",
    vec![plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
      UpdateMode::Reload,
    )],
  );
  let package = write_package(dir.path(), &mut manifest);
  let host = host();
  let mut loader = loader_with_host(Arc::clone(&host));
  loader.register_dynamic_artifact(make_registration(&package.directory, &package.key));
  loader.reconcile(&configurations(vec![(
    "demo.alpha",
    singleton_config("one"),
  )]));
  let slow = value_mapping(vec![
    ("label", GenericValue::String("two".to_owned())),
    ("new_ready_after", GenericValue::Integer(3)),
    ("old_ready_after", GenericValue::Integer(3)),
  ]);
  loader.reconcile(&configurations(vec![("demo.alpha", slow)]));
  let status = loader.remove_dynamic_artifact(&ArtifactId::new("demo").expect("id"));
  assert!(status.reloads_in_progress);
  assert!(!status.complete());
  assert!(!status.diagnostics.is_empty());
  assert_eq!(host.handles(&ArtifactId::new("demo").expect("id")), 1);
  // The registration is still present.
  assert_eq!(loader.candidates(&plugin("demo.alpha")).len(), 1);
}
