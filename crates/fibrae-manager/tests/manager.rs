//! Manager lifecycle tests with the real cdylib fixture.

#![expect(clippy::expect_used, reason = "test assertions use expect")]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use fibrae_abi::{AbiDescriptor, ArtifactId};
use fibrae_artifacts::{ArtifactHost, ArtifactState, TrustPolicy as HostTrustPolicy};
use fibrae_config::{
  ConfigBinding, ConfigDocument, ConfigEdit, ConfigError, ConfigPath, ConfigStore, Origin, Value,
};
use fibrae_distribution::{
  Dependency, Manifest, Metadata, PackageSource, Payload, Sources, TrustPolicy, digest_bytes,
  generate_signing_key, read_local_package, sign_manifest, trusted_key_from_pkcs8,
  verify_local_package,
};
use fibrae_manager::{
  ActivationRequest, ActivePlugin, Approval, Confirmation, Event, EventSink, HISTORY_LIMIT,
  HistoryEntry, Manager, ManagerConfig, ManagerError, PluginLifecycle, Request, ScannedPackage,
  Step,
};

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
    .unwrap_or_else(|| panic!("artifact fixture not built"))
}

fn abi() -> AbiDescriptor {
  AbiDescriptor {
    version: AbiDescriptor::CURRENT,
    interface: "fibrae.test".into(),
    target: std::env::consts::ARCH.into(),
    pointer_width: usize::BITS as u16,
  }
}

fn manifest(id: &str, version: &str) -> Manifest {
  Manifest {
    schema_version: 1,
    id: id.into(),
    version: version.parse().expect("version"),
    abi: abi(),
    entries: vec!["entry".into()],
    capabilities: vec!["cap".into()],
    dependencies: Vec::new(),
    conflicts: Vec::new(),
    payload: Payload {
      file: "payload.so".into(),
      digest: String::new(),
      size: 0,
    },
    metadata: Metadata::default(),
    config: None,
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

struct TestLifecycle {
  host: Arc<ArtifactHost>,
}

struct TestActive {
  lease: fibrae_artifacts::ArtifactLease,
}

impl ActivePlugin for TestActive {
  fn deactivate(self: Box<Self>) -> Result<(), ManagerError> {
    self.lease.release();
    Ok(())
  }
}

impl PluginLifecycle for TestLifecycle {
  fn activate(&self, request: ActivationRequest) -> Result<Box<dyn ActivePlugin>, ManagerError> {
    let lease = self
      .host
      .acquire(&request.id)
      .map_err(|error| ManagerError::Artifact(error.to_string()))?;
    Ok(Box::new(TestActive { lease }))
  }
}

struct Harness {
  directory: tempfile::TempDir,
  manager: Manager,
  key: Vec<u8>,
  package_dir: PathBuf,
  host: Arc<ArtifactHost>,
}

fn harness() -> Harness {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let trusted = trusted_key_from_pkcs8(&key, Some("test".into())).expect("trusted");
  let host = Arc::new(ArtifactHost::new(HostTrustPolicy {
    allowed_digests: Vec::new(),
    require_user_authorization: true,
  }));
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: Arc::clone(&host),
    trust: TrustPolicy::signed(vec![trusted]),
    sources: Sources {
      directories: vec![package_dir.clone()],
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::new(TestLifecycle {
      host: Arc::clone(&host),
    }),
    config: None,
    events: None,
  })
  .expect("manager");
  Harness {
    directory,
    manager,
    key,
    package_dir,
    host,
  }
}

struct SwitchableLifecycle {
  host: Arc<ArtifactHost>,
  fail: AtomicBool,
}

impl PluginLifecycle for SwitchableLifecycle {
  fn activate(&self, request: ActivationRequest) -> Result<Box<dyn ActivePlugin>, ManagerError> {
    if self.fail.load(Ordering::SeqCst) {
      return Err(ManagerError::Lifecycle("injected failure".into()));
    }
    let lease = self
      .host
      .acquire(&request.id)
      .map_err(|error| ManagerError::Artifact(error.to_string()))?;
    Ok(Box::new(TestActive { lease }))
  }
}

fn open_manager(
  directory: &Path,
  key: &[u8],
  sources: Vec<PathBuf>,
  root: &str,
  events: Option<Arc<dyn EventSink>>,
) -> Manager {
  let host = Arc::new(ArtifactHost::new(HostTrustPolicy::default()));
  Manager::open(ManagerConfig {
    root: directory.join(root),
    host: Arc::clone(&host),
    trust: TrustPolicy::signed(vec![
      trusted_key_from_pkcs8(key, Some("test".into())).expect("trusted"),
    ]),
    sources: Sources {
      directories: sources,
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::new(TestLifecycle { host }),
    config: None,
    events,
  })
  .expect("manager")
}

fn install_directly(manager: &Manager, directory: &Path, key: &[u8]) {
  let local = read_local_package(directory).expect("local package");
  let trust = TrustPolicy::signed(vec![
    trusted_key_from_pkcs8(key, Some("test".into())).expect("trusted"),
  ]);
  let report = verify_local_package(&local, &trust).expect("verify");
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

#[test]
fn install_activate_rollback_and_uninstall_use_the_real_fixture() {
  let harness = harness();
  let plan = harness
    .manager
    .plan(Request::Install {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("plan");
  assert!(plan.confirmations.is_empty());
  harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  let plan = harness
    .manager
    .plan(Request::Activate {
      id: "demo".into(),
      version: None,
    })
    .expect("plan activate");
  assert!(plan.confirmations.contains(&Confirmation::NativeLoad));
  let error = harness
    .manager
    .execute(&plan, None)
    .expect_err("confirmation required");
  assert_eq!(error.code(), "confirmation_required");
  harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("activate");
  let view = harness
    .manager
    .snapshot()
    .expect("snapshot")
    .pop()
    .expect("view");
  assert!(view.active);
  assert_eq!(view.current.as_deref(), Some("1.0.0"));
  assert!(view.leases.is_some_and(|leases| leases >= 1));
  let error = harness
    .manager
    .plan(Request::Rollback { id: "demo".into() })
    .expect_err("no previous version");
  assert_eq!(error.code(), "invalid_request");

  let plan = harness
    .manager
    .plan(Request::Deactivate { id: "demo".into() })
    .expect("plan deactivate");
  harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("deactivate");
  assert!(!harness.manager.snapshot().expect("snapshot")[0].active);

  let plan = harness
    .manager
    .plan(Request::Uninstall {
      id: "demo".into(),
      cascade: false,
    })
    .expect("plan uninstall");
  assert!(plan.confirmations.contains(&Confirmation::RemovePackage));
  harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("uninstall");
  assert!(harness.manager.installed().expect("installed").is_empty());
}

#[test]
fn update_and_rollback_switch_versions() {
  let harness = harness();
  let mut manifest = manifest("demo", "2.0.0");
  write_package(
    &harness.directory.path().join("available").join("demo2"),
    &mut manifest,
    &harness.key,
  );
  // The source directory scans child directories as separate package dirs.
  let manager = Manager::open(ManagerConfig {
    root: harness.directory.path().join("state2"),
    host: Arc::clone(&harness.host),
    trust: TrustPolicy::signed(vec![
      trusted_key_from_pkcs8(&harness.key, Some("test".into())).expect("trusted"),
    ]),
    sources: Sources {
      directories: vec![
        harness.package_dir.clone(),
        harness.directory.path().join("available").join("demo2"),
      ],
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::new(TestLifecycle {
      host: Arc::clone(&harness.host),
    }),
    config: None,
    events: None,
  })
  .expect("manager");
  let plan = manager
    .plan(Request::Install {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("plan");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install 1");
  let plan = manager
    .plan(Request::Install {
      id: "demo".into(),
      version: Some("2.0.0".into()),
    })
    .expect("plan");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install 2");
  let plan = manager
    .plan(Request::Activate {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("plan activate");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("activate 1");
  let plan = manager
    .plan(Request::Update { id: "demo".into() })
    .expect("plan update");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("update");
  assert_eq!(
    manager.snapshot().expect("snapshot")[0].current.as_deref(),
    Some("2.0.0")
  );
  let plan = manager
    .plan(Request::Rollback { id: "demo".into() })
    .expect("plan rollback");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("rollback");
  assert_eq!(
    manager.snapshot().expect("snapshot")[0].current.as_deref(),
    Some("1.0.0")
  );
  assert_eq!(
    manager.snapshot().expect("snapshot")[0].previous.as_deref(),
    Some("2.0.0")
  );
  let plan = manager
    .plan(Request::Rollback { id: "demo".into() })
    .expect("plan second rollback");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("second rollback");
  let view = manager.snapshot().expect("snapshot").remove(0);
  assert_eq!(view.current.as_deref(), Some("2.0.0"));
  assert_eq!(view.previous.as_deref(), Some("1.0.0"));
}

#[test]
fn trust_rejection_happens_before_native_load() {
  let harness = harness();
  let manager = Manager::open(ManagerConfig {
    root: harness.directory.path().join("state-untrusted"),
    host: Arc::clone(&harness.host),
    trust: TrustPolicy::signed(vec![
      trusted_key_from_pkcs8(&generate_signing_key().expect("other"), None).expect("trusted"),
    ]),
    sources: Sources {
      directories: vec![harness.package_dir.clone()],
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::new(TestLifecycle {
      host: Arc::clone(&harness.host),
    }),
    config: None,
    events: None,
  })
  .expect("manager");
  let plan = manager
    .plan(Request::Install {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("plan");
  assert!(!plan.packages[0].allowed);
  let error = manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect_err("denied");
  assert_eq!(error.code(), "policy_denied");
  assert!(harness.host.artifact_ids().is_empty());
}

#[test]
fn a_stale_plan_is_rejected() {
  let harness = harness();
  let first = harness
    .manager
    .plan(Request::Install {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("plan");
  let second = first.clone();
  harness
    .manager
    .execute(&first, Some(&Approval::grant(&first)))
    .expect("install");
  let error = harness
    .manager
    .execute(&second, Some(&Approval::grant(&second)))
    .expect_err("stale");
  assert_eq!(error.code(), "stale_plan");
}

#[test]
fn uninstall_refuses_reverse_dependents_without_cascade() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let trusted = trusted_key_from_pkcs8(&key, None).expect("trusted");
  let base_dir = directory.path().join("available").join("base");
  let dependent_dir = directory.path().join("available").join("dependent");
  let mut base = manifest("base", "1.0.0");
  write_package(&base_dir, &mut base, &key);
  let mut dependent = manifest("dependent", "1.0.0");
  dependent.dependencies = vec![Dependency {
    id: "base".into(),
    requirement: "^1".into(),
  }];
  write_package(&dependent_dir, &mut dependent, &key);
  let host = Arc::new(ArtifactHost::new(HostTrustPolicy::default()));
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: Arc::clone(&host),
    trust: TrustPolicy::signed(vec![trusted]),
    sources: Sources {
      directories: vec![base_dir, dependent_dir],
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::new(TestLifecycle {
      host: Arc::clone(&host),
    }),
    config: None,
    events: None,
  })
  .expect("manager");
  let plan = manager
    .plan(Request::Install {
      id: "dependent".into(),
      version: Some("1.0.0".into()),
    })
    .expect("plan");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  let error = manager
    .plan(Request::Uninstall {
      id: "base".into(),
      cascade: false,
    })
    .expect_err("reverse dependency");
  assert_eq!(error.code(), "reverse_dependency");
}

#[test]
fn a_failed_lifecycle_activation_rolls_back_to_the_previous_generation() {
  struct FailingLifecycle {
    host: Arc<ArtifactHost>,
    fail: bool,
  }
  impl PluginLifecycle for FailingLifecycle {
    fn activate(&self, request: ActivationRequest) -> Result<Box<dyn ActivePlugin>, ManagerError> {
      if self.fail {
        return Err(ManagerError::Lifecycle("injected failure".into()));
      }
      let lease = self.host.acquire(&request.id).expect("lease");
      Ok(Box::new(TestActive { lease }))
    }
  }
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let trusted = trusted_key_from_pkcs8(&key, None).expect("trusted");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let host = Arc::new(ArtifactHost::new(HostTrustPolicy::default()));
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: Arc::clone(&host),
    trust: TrustPolicy::signed(vec![trusted]),
    sources: Sources {
      directories: vec![package_dir.clone()],
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::new(FailingLifecycle {
      host: Arc::clone(&host),
      fail: true,
    }),
    config: None,
    events: None,
  })
  .expect("manager");
  let plan = manager
    .plan(Request::Install {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("plan");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  let plan = manager
    .plan(Request::Activate {
      id: "demo".into(),
      version: None,
    })
    .expect("plan");
  let error = manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect_err("activation fails");
  assert_eq!(error.code(), "lifecycle");
  assert!(!manager.snapshot().expect("snapshot")[0].active);
  for id in host.artifact_ids() {
    for (generation, state, _) in host.generations(&id) {
      assert_ne!(state, ArtifactState::Published, "{generation:?}");
    }
  }
}

#[test]
fn configuration_edits_go_through_the_generic_store() {
  let harness = harness();
  let package_dir = harness.directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  manifest.config = Some(fibrae_config::Schema::Mapping {
    fields: vec![
      fibrae_config::Field::new(
        "port",
        fibrae_config::Schema::Integer {
          min: Some(1),
          max: Some(65535),
        },
      )
      .required(),
      fibrae_config::Field::new(
        "token",
        fibrae_config::Schema::String {
          min_len: None,
          max_len: None,
        },
      )
      .secret(),
    ],
    additional: fibrae_config::AdditionalFields::Deny,
  });
  write_package(&package_dir, &mut manifest, &harness.key);
  let config_dir = harness.directory.path().join("config");
  let store: Arc<dyn ConfigStore> = Arc::new(fibrae_kdl::KdlConfigStore::new(&config_dir));
  let manager = Manager::open(ManagerConfig {
    root: harness.directory.path().join("state-config"),
    host: Arc::clone(&harness.host),
    trust: TrustPolicy::signed(vec![
      trusted_key_from_pkcs8(&harness.key, None).expect("trusted"),
    ]),
    sources: Sources {
      directories: vec![package_dir.clone()],
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::new(TestLifecycle {
      host: Arc::clone(&harness.host),
    }),
    config: Some(store),
    events: None,
  })
  .expect("manager");
  let plan = manager
    .plan(Request::Install {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("plan");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  let plan = manager
    .plan(Request::Activate {
      id: "demo".into(),
      version: None,
    })
    .expect("plan");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("activate");
  // Write config before the document exists: the manager's KDL store starts empty.
  fs::create_dir_all(&config_dir).expect("config dir");
  fs::write(
    config_dir.join("demo.kdl"),
    "// user comment\nport 8080\ntoken secret\n",
  )
  .expect("config");
  let read = manager.read_config("demo").expect("read");
  assert_eq!(read.get(&ConfigPath::key("token")), Ok(&Value::Redacted));
  let edited = manager
    .write_config(
      "demo",
      &[ConfigEdit::set(
        ConfigPath::key("port"),
        Value::Integer(9090),
      )],
    )
    .expect("write");
  assert_eq!(
    edited.get(&ConfigPath::key("port")),
    Ok(&Value::Integer(9090))
  );
  let saved = fs::read_to_string(config_dir.join("demo.kdl")).expect("saved");
  assert!(saved.contains("// user comment"), "{saved}");
  assert!(saved.contains("port 9090"), "{saved}");
}

/// A format-neutral store used to prove the manager knows no syntax. It keeps
/// one mapping per owner in memory and records saves so tests can assert on
/// side effects.
#[derive(Default)]
struct FakeStore {
  documents: Mutex<std::collections::BTreeMap<String, Value>>,
  saves: Mutex<Vec<String>>,
}

struct FakeDocument {
  value: Value,
}

impl ConfigDocument for FakeDocument {
  fn read(&self, path: &ConfigPath) -> Result<Value, ConfigError> {
    self.value.get(path).cloned()
  }

  fn origin(&self, _path: &ConfigPath) -> Option<Origin> {
    None
  }

  fn apply(&mut self, edits: &[ConfigEdit]) -> Result<(), ConfigError> {
    self.value = fibrae_config::apply_edits(&self.value, edits)?;
    Ok(())
  }

  fn render(&self) -> String {
    format!("{:?}", self.value)
  }
}

impl ConfigStore for FakeStore {
  fn open(&self, binding: &ConfigBinding) -> Result<Box<dyn ConfigDocument>, ConfigError> {
    let value = self
      .documents
      .lock()
      .expect("documents")
      .get(&binding.owner)
      .cloned()
      .unwrap_or_else(|| Value::mapping(fibrae_config::Mapping::new()));
    Ok(Box::new(FakeDocument { value }))
  }

  fn save(
    &self,
    binding: &ConfigBinding,
    document: &dyn ConfigDocument,
  ) -> Result<(), ConfigError> {
    let value = document.read(&ConfigPath::empty())?;
    self
      .documents
      .lock()
      .expect("documents")
      .insert(binding.owner.clone(), value);
    self
      .saves
      .lock()
      .expect("saves")
      .push(binding.owner.clone());
    Ok(())
  }
}

fn config_schema() -> fibrae_config::Schema {
  fibrae_config::Schema::Mapping {
    fields: vec![
      fibrae_config::Field::new(
        "port",
        fibrae_config::Schema::Integer {
          min: Some(1),
          max: Some(65535),
        },
      )
      .required(),
      fibrae_config::Field::new(
        "token",
        fibrae_config::Schema::String {
          min_len: None,
          max_len: None,
        },
      )
      .secret(),
    ],
    additional: fibrae_config::AdditionalFields::Deny,
  }
}

#[test]
fn configuration_plans_are_side_effect_free_and_execute_through_the_store() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  manifest.config = Some(config_schema());
  write_package(&package_dir, &mut manifest, &key);
  let store = Arc::new(FakeStore::default());
  let host = Arc::new(ArtifactHost::new(HostTrustPolicy::default()));
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: Arc::clone(&host),
    trust: TrustPolicy::signed(vec![trusted_key_from_pkcs8(&key, None).expect("trusted")]),
    sources: Sources {
      directories: vec![package_dir],
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::new(TestLifecycle { host }),
    config: Some(Arc::clone(&store) as Arc<dyn ConfigStore>),
    events: None,
  })
  .expect("manager");
  let plan = manager
    .plan(Request::Install {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("install plan");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  let edits = [
    ConfigEdit::set(ConfigPath::key("port"), Value::Integer(8080)),
    ConfigEdit::set(
      ConfigPath::key("token"),
      Value::String("super-secret".into()),
    ),
  ];
  let plan = manager
    .plan(Request::Configure {
      id: "demo".into(),
      edits: edits.to_vec(),
    })
    .expect("configure plan");
  assert!(plan.confirmations.is_empty());
  assert!(plan.packages.is_empty());
  assert_eq!(
    plan.steps,
    vec![Step::Configure {
      id: "demo".into(),
      edits: edits.to_vec(),
    }]
  );
  let json = serde_json::to_value(&plan).expect("plan json");
  assert_eq!(json["request"]["operation"], "configure");
  assert_eq!(json["steps"][0]["step"], "configure");
  assert_eq!(json["request"]["edits"][0]["edit"], "set");
  // Planning opened the document and validated the edits, but did not save.
  assert!(store.saves.lock().expect("saves").is_empty());
  assert!(
    store
      .documents
      .lock()
      .expect("documents")
      .get("demo")
      .is_none()
  );
  let plan_json = serde_json::to_string(&plan).expect("plan text");
  let decoded: fibrae_manager::Plan = serde_json::from_str(&plan_json).expect("plan decode");
  assert_eq!(decoded.id, plan.id);
  assert_eq!(decoded.revision, plan.revision);
  assert_eq!(decoded.request, plan.request);
  assert_eq!(decoded.steps, plan.steps);
  let result = manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("configure");
  assert_eq!(result.events.len(), 1);
  assert_eq!(result.events[0].code, "configured");
  assert_eq!(result.history.len(), 1);
  assert_eq!(result.history[0].operation, "configure");
  assert_eq!(
    store.documents.lock().expect("documents").get("demo"),
    Some(&Value::mapping(fibrae_config::Mapping::from_pairs([
      ("port", Value::Integer(8080)),
      ("token", Value::String("super-secret".into())),
    ])))
  );
  // No secret value appears in an event, history, or journal.
  let serialized = serde_json::to_string(&result).expect("result json");
  assert!(!serialized.contains("super-secret"), "{serialized}");
  assert!(!serialized.contains("8080"), "{serialized}");
  let history = serde_json::to_string(&manager.history()).expect("history json");
  assert!(!history.contains("super-secret"), "{history}");
  // The read path still returns a redacted scalar.
  let read = manager.read_config("demo").expect("read");
  assert_eq!(read.get(&ConfigPath::key("token")), Ok(&Value::Redacted));
}

#[test]
fn invalid_configuration_plans_do_not_save() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  manifest.config = Some(config_schema());
  write_package(&package_dir, &mut manifest, &key);
  let store = Arc::new(FakeStore::default());
  store.documents.lock().expect("documents").insert(
    "demo".into(),
    Value::mapping(fibrae_config::Mapping::from_pairs([
      ("port", Value::Integer(8080)),
      ("token", Value::String("super-secret".into())),
    ])),
  );
  let host = Arc::new(ArtifactHost::new(HostTrustPolicy::default()));
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: Arc::clone(&host),
    trust: TrustPolicy::signed(vec![trusted_key_from_pkcs8(&key, None).expect("trusted")]),
    sources: Sources {
      directories: vec![package_dir],
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::new(TestLifecycle { host }),
    config: Some(Arc::clone(&store) as Arc<dyn ConfigStore>),
    events: None,
  })
  .expect("manager");
  let plan = manager
    .plan(Request::Install {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("install plan");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  let error = manager
    .plan(Request::Configure {
      id: "demo".into(),
      edits: vec![ConfigEdit::set(
        ConfigPath::key("port"),
        Value::Integer(70000),
      )],
    })
    .expect_err("out of range");
  assert_eq!(error.code(), "config");
  assert!(error.to_string().contains("port"), "{error}");
  assert!(!error.to_string().contains("super-secret"), "{error}");
  assert!(store.saves.lock().expect("saves").is_empty());
  // The document is unchanged.
  assert_eq!(
    store
      .documents
      .lock()
      .expect("documents")
      .get("demo")
      .and_then(|value| value.get(&ConfigPath::key("port")).ok()),
    Some(&Value::Integer(8080))
  );
}

#[test]
fn manager_state_and_history_survive_a_restart() {
  let harness = harness();
  let plan = harness
    .manager
    .plan(Request::Install {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("plan");
  harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  let history = harness.manager.history();
  assert!(
    history
      .iter()
      .any(|entry| entry.operation == "install" && entry.succeeded)
  );
  let revision = harness.manager.revision();
  drop(harness.manager);
  let manager = Manager::open(ManagerConfig {
    root: harness.directory.path().join("state"),
    host: Arc::clone(&harness.host),
    trust: TrustPolicy::signed(vec![
      trusted_key_from_pkcs8(&harness.key, None).expect("trusted"),
    ]),
    sources: Sources::new(),
    lifecycle: Arc::new(TestLifecycle {
      host: Arc::clone(&harness.host),
    }),
    config: None,
    events: None,
  })
  .expect("reopen");
  assert_eq!(manager.revision(), revision);
  assert!(
    manager
      .history()
      .iter()
      .any(|entry| entry.operation == "install")
  );
  assert!(manager.snapshot().expect("snapshot")[0].current.is_none());
  assert!(!manager.snapshot().expect("snapshot")[0].active);
}

#[test]
fn an_interrupted_journal_recovers_to_the_previous_state() {
  let harness = harness();
  let plan = harness
    .manager
    .plan(Request::Install {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("plan");
  harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  drop(harness.manager);
  let state_root = harness.directory.path().join("state");
  let state = fs::read_to_string(state_root.join("state.json")).expect("state");
  fs::write(
    state_root.join("journal.json"),
    serde_json::json!({
      "previous": serde_json::from_str::<serde_json::Value>(&state).expect("state json"),
      "request": {"operation": "install", "id": "demo", "version": "1.0.0"}
    })
    .to_string(),
  )
  .expect("journal");
  let manager = Manager::open(ManagerConfig {
    root: state_root,
    host: Arc::clone(&harness.host),
    trust: TrustPolicy::signed(vec![
      trusted_key_from_pkcs8(&harness.key, None).expect("trusted"),
    ]),
    sources: Sources::new(),
    lifecycle: Arc::new(TestLifecycle {
      host: Arc::clone(&harness.host),
    }),
    config: None,
    events: None,
  })
  .expect("recover");
  assert!(
    manager
      .history()
      .iter()
      .any(|entry| entry.operation == "recover")
  );
  assert!(!harness.directory.path().join("state/journal.json").exists());
}

#[test]
fn plan_exposes_dependency_and_confirmation_data() {
  let harness = harness();
  let plan = harness
    .manager
    .plan(Request::Install {
      id: "demo".into(),
      version: None,
    })
    .expect("plan");
  assert_eq!(plan.packages.len(), 1);
  assert_eq!(plan.packages[0].manifest.id, "demo");
  let json = serde_json::to_value(&plan).expect("plan serializes");
  assert_eq!(json["request"]["operation"], "install");
  let approvals: BTreeSet<Confirmation> = plan.confirmations.iter().copied().collect();
  assert!(approvals.is_empty());
}

#[test]
fn manager_normal_dependencies_exclude_ui_and_format_crates() {
  let manifest = include_str!("../Cargo.toml");
  let normal = manifest
    .split("[dev-dependencies]")
    .next()
    .expect("normal dependency section");
  for forbidden in [
    "ratatui",
    "crossterm",
    "egui",
    "iced",
    "kdl",
    "oneyaml",
    "serde_yaml",
  ] {
    assert!(
      !normal.contains(forbidden),
      "manager must not depend on {forbidden}"
    );
  }
  let _ = ConfigBinding::new("demo");
  let _ = std::fs::read(fixture_path()).expect("fixture exists");
}

#[test]
fn scan_sources_reports_packages_without_loading_native_code() {
  let harness = harness();
  let scanned = harness.manager.scan_sources().expect("scan");
  assert_eq!(scanned.len(), 1);
  let package = &scanned[0];
  assert_eq!(package.id, "demo");
  assert_eq!(package.version, "1.0.0");
  assert!(package.abi_ok);
  assert!(package.allowed);
  assert!(package.report.allowed);
  assert_eq!(package.manifest.entries, vec!["entry"]);
  assert_eq!(package.manifest.capabilities, vec!["cap"]);
  assert!(package.dependency_status.is_satisfied());
  assert!(matches!(package.source, PackageSource::Directory { .. }));
  assert!(harness.host.artifact_ids().is_empty());
  let json = serde_json::to_value(package).expect("serialize");
  assert_eq!(json["id"], "demo");
  assert_eq!(json["dependency_status"]["status"], "satisfied");
  let decoded: ScannedPackage = serde_json::from_value(json).expect("deserialize");
  assert_eq!(decoded, *package);
}

#[test]
fn scan_sources_reports_verification_and_dependency_problems() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("packages").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  manifest.dependencies = vec![Dependency {
    id: "missing".into(),
    requirement: "^1".into(),
  }];
  write_package(&package_dir, &mut manifest, &key);
  let manager = open_manager(
    directory.path(),
    &generate_signing_key().expect("other"),
    vec![package_dir],
    "state",
    None,
  );
  let scanned = manager.scan_sources().expect("scan");
  assert_eq!(scanned.len(), 1);
  let package = &scanned[0];
  assert!(!package.allowed);
  assert!(!package.report.allowed);
  assert!(!package.dependency_status.is_satisfied());
  assert_eq!(package.dependency_status.code(), Some("dependency_missing"));
  assert_eq!(package.report.signature, "untrusted");
  assert!(manager.host().artifact_ids().is_empty());
}

#[test]
fn inspect_returns_one_view_or_not_installed() {
  let harness = harness();
  let error = harness.manager.inspect("demo").expect_err("not installed");
  assert_eq!(error.code(), "not_installed");
  let plan = harness
    .manager
    .plan(Request::Install {
      id: "demo".into(),
      version: None,
    })
    .expect("plan");
  harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  let view = harness.manager.inspect("demo").expect("inspect");
  assert_eq!(view.id, "demo");
  assert_eq!(view.installed, vec!["1.0.0"]);
  let error = harness.manager.inspect("other").expect_err("missing");
  assert_eq!(error.code(), "not_installed");
}

#[test]
fn events_are_delivered_to_the_configured_sink() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("packages").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let sink = Arc::new(RecordingSink::default());
  let manager = open_manager(
    directory.path(),
    &key,
    vec![package_dir],
    "state",
    Some(Arc::clone(&sink) as Arc<dyn EventSink>),
  );
  let plan = manager
    .plan(Request::Install {
      id: "demo".into(),
      version: None,
    })
    .expect("plan");
  assert!(sink.events.lock().expect("events").is_empty());
  let result = manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  assert_eq!(
    sink.events.lock().expect("events").as_slice(),
    result.events.as_slice()
  );
  let plan = manager
    .plan(Request::Activate {
      id: "demo".into(),
      version: None,
    })
    .expect("plan activate");
  let result = manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("activate");
  assert!(result.events.iter().any(|event| event.code == "activated"));
  assert_eq!(
    sink.events.lock().expect("events").len(),
    result.events.len() + 1
  );
  let plan = manager
    .plan(Request::Deactivate { id: "demo".into() })
    .expect("plan deactivate");
  let result = manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("deactivate");
  assert!(
    result
      .events
      .iter()
      .any(|event| event.code == "deactivated")
  );
  assert_eq!(
    sink.events.lock().expect("events").len(),
    result.events.len() + 2
  );
  let plan = manager
    .plan(Request::Uninstall {
      id: "demo".into(),
      cascade: false,
    })
    .expect("plan uninstall");
  let result = manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("uninstall");
  assert!(result.events.iter().any(|event| event.code == "removed"));
  assert_eq!(
    sink.events.lock().expect("events").len(),
    result.events.len() + 3
  );
}

#[test]
fn a_panicking_event_sink_does_not_poison_manager_state() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("packages").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let manager = open_manager(
    directory.path(),
    &key,
    vec![package_dir],
    "state",
    Some(Arc::new(PanicSink)),
  );
  let plan = manager
    .plan(Request::Install {
      id: "demo".into(),
      version: None,
    })
    .expect("plan");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install despite sink panic");
  let plan = manager
    .plan(Request::Activate {
      id: "demo".into(),
      version: None,
    })
    .expect("plan activate");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("activate despite sink panic");
  assert!(manager.inspect("demo").expect("inspect").active);
}

#[test]
fn history_page_returns_most_recent_entries_and_history_is_bounded() {
  let harness = harness();
  let plan = harness
    .manager
    .plan(Request::Install {
      id: "demo".into(),
      version: None,
    })
    .expect("plan");
  harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  let plan = harness
    .manager
    .plan(Request::Activate {
      id: "demo".into(),
      version: None,
    })
    .expect("plan activate");
  harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("activate");
  let all = harness.manager.history();
  assert_eq!(all.len(), 2);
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
  let plan = harness
    .manager
    .plan(Request::Install {
      id: "demo".into(),
      version: None,
    })
    .expect("plan");
  harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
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
  let manager = open_manager(
    harness.directory.path(),
    &harness.key,
    Vec::new(),
    "state",
    None,
  );
  let history = manager.history();
  assert_eq!(history.len(), HISTORY_LIMIT);
  assert_eq!(history.first().expect("first").operation, "op-5");
  assert_eq!(
    history.last().expect("last").operation,
    format!("op-{}", HISTORY_LIMIT + 4)
  );
  let page = manager.history_page(3);
  assert_eq!(page.len(), 3);
  assert_eq!(page, history[history.len() - 3..].to_vec());
}

#[test]
fn planning_an_installed_version_is_idempotent() {
  let harness = harness();
  let plan = harness
    .manager
    .plan(Request::Install {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("plan");
  harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  let plan = harness
    .manager
    .plan(Request::Install {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("plan reinstall");
  assert!(
    !plan
      .steps
      .iter()
      .any(|step| matches!(step, Step::Install { .. })),
    "{plan:?}"
  );
  assert!(plan.packages.is_empty());
  assert!(plan.warnings.is_empty(), "{plan:?}");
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
  dependent.dependencies = vec![Dependency {
    id: "base".into(),
    requirement: "^1".into(),
  }];
  write_package(&dependent_dir, &mut dependent, &key);
  let manager = open_manager(directory.path(), &key, vec![dependent_dir], "state", None);
  install_directly(&manager, &base_dir, &key);
  let plan = manager
    .plan(Request::Install {
      id: "dependent".into(),
      version: None,
    })
    .expect("plan");
  assert!(plan.steps.iter().any(|step| matches!(
    step,
    Step::Install { id, .. } if id == "dependent"
  )));
  assert!(!plan.steps.iter().any(|step| matches!(
    step,
    Step::Install { id, .. } if id == "base"
  )));
  assert!(
    plan
      .packages
      .iter()
      .all(|package| package.manifest.id != "base")
  );
  assert!(
    plan.warnings.iter().any(|warning| warning.contains("base")),
    "{plan:?}"
  );
}

#[test]
fn an_abi_mismatch_is_rejected_before_install() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  manifest.abi.version = fibrae_abi::AbiDescriptor::CURRENT + 1;
  write_package(&package_dir, &mut manifest, &key);
  let host = Arc::new(ArtifactHost::new(HostTrustPolicy::default()));
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: Arc::clone(&host),
    trust: TrustPolicy::signed(vec![trusted_key_from_pkcs8(&key, None).expect("trusted")]),
    sources: Sources {
      directories: vec![package_dir],
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::new(TestLifecycle {
      host: Arc::clone(&host),
    }),
    config: None,
    events: None,
  })
  .expect("manager");
  let error = manager
    .plan(Request::Install {
      id: "demo".into(),
      version: None,
    })
    .expect_err("abi mismatch");
  assert_eq!(error.code(), "abi_mismatch");
  let scanned = manager.scan_sources().expect("scan");
  assert_eq!(scanned.len(), 1);
  assert!(!scanned[0].abi_ok);
  assert!(host.artifact_ids().is_empty());
}
#[test]
fn a_missing_dependency_surfaces_a_dependency_missing_code() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("packages").join("dependent");
  let mut dependent = manifest("dependent", "1.0.0");
  dependent.dependencies = vec![Dependency {
    id: "base".into(),
    requirement: "^1".into(),
  }];
  write_package(&package_dir, &mut dependent, &key);
  let manager = open_manager(directory.path(), &key, vec![package_dir], "state", None);
  let error = manager
    .plan(Request::Install {
      id: "dependent".into(),
      version: None,
    })
    .expect_err("missing dependency");
  assert_eq!(error.code(), "dependency_missing");
}

#[test]
fn a_dependency_cycle_surfaces_a_dependency_cycle_code() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let a_dir = directory.path().join("packages").join("a");
  let b_dir = directory.path().join("packages").join("b");
  let mut a = manifest("a", "1.0.0");
  a.dependencies = vec![Dependency {
    id: "b".into(),
    requirement: "^1".into(),
  }];
  let mut b = manifest("b", "1.0.0");
  b.dependencies = vec![Dependency {
    id: "a".into(),
    requirement: "^1".into(),
  }];
  write_package(&a_dir, &mut a, &key);
  write_package(&b_dir, &mut b, &key);
  let manager = open_manager(directory.path(), &key, vec![a_dir, b_dir], "state", None);
  let error = manager
    .plan(Request::Install {
      id: "a".into(),
      version: None,
    })
    .expect_err("cycle");
  assert_eq!(error.code(), "dependency_cycle");
}

#[test]
fn conflicting_candidates_are_rejected_as_ambiguous() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let first_dir = directory.path().join("packages").join("first");
  let second_dir = directory.path().join("packages").join("second");
  let mut first = manifest("demo", "1.0.0");
  write_package_payload(&first_dir, &mut first, &key, b"first payload");
  let mut second = manifest("demo", "1.0.0");
  write_package_payload(&second_dir, &mut second, &key, b"second payload");
  let manager = open_manager(
    directory.path(),
    &key,
    vec![first_dir, second_dir],
    "state",
    None,
  );
  let error = manager
    .plan(Request::Install {
      id: "demo".into(),
      version: None,
    })
    .expect_err("ambiguous");
  assert_eq!(error.code(), "ambiguous_candidate");
  let scanned = manager.scan_sources().expect("scan");
  assert_eq!(scanned.len(), 2);
  assert!(
    scanned
      .iter()
      .all(|package| package.dependency_status.code() == Some("ambiguous_candidate"))
  );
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
  let manager = open_manager(
    directory.path(),
    &key,
    vec![base_dir, other_dir],
    "state",
    None,
  );
  install_directly(
    &manager,
    &directory.path().join("available").join("base"),
    &key,
  );
  let error = manager
    .plan(Request::Install {
      id: "other".into(),
      version: None,
    })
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
  plugin.dependencies = vec![Dependency {
    id: "base".into(),
    requirement: "^1".into(),
  }];
  plugin.conflicts = vec!["base".into()];
  write_package(&plugin_dir, &mut plugin, &key);
  let mut base = manifest("base", "1.0.0");
  write_package(&base_dir, &mut base, &key);
  let manager = open_manager(
    directory.path(),
    &key,
    vec![plugin_dir, base_dir],
    "state",
    None,
  );
  let error = manager
    .plan(Request::Install {
      id: "plugin".into(),
      version: None,
    })
    .expect_err("conflict");
  assert_eq!(error.code(), "dependency_conflict");
}

#[test]
fn uninstall_waits_for_other_leases_then_reaps() {
  let harness = harness();
  let plan = harness
    .manager
    .plan(Request::Install {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("plan");
  harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  let plan = harness
    .manager
    .plan(Request::Activate {
      id: "demo".into(),
      version: None,
    })
    .expect("plan activate");
  harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("activate");
  // A host component holds its own lease on the active generation.
  let artifact_id = ArtifactId::new("demo".to_owned()).expect("artifact id");
  let generation = harness
    .manager
    .snapshot()
    .expect("snapshot")
    .remove(0)
    .generation
    .expect("generation");
  let extra = harness
    .host
    .acquire_at(
      &artifact_id,
      fibrae_artifacts::ArtifactGeneration::from_u64(generation),
    )
    .expect("extra lease");
  let plan = harness
    .manager
    .plan(Request::Uninstall {
      id: "demo".into(),
      cascade: false,
    })
    .expect("plan uninstall");
  let result = harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("uninstall request");
  assert!(
    result
      .events
      .iter()
      .any(|event| event.code == "removal_pending")
  );
  assert!(!result.events.iter().any(|event| event.code == "removed"));
  // Store files remain while the lease is held.
  assert_eq!(harness.manager.installed().expect("installed").len(), 1);
  let view = harness.manager.inspect("demo").expect("view");
  assert!(view.pending_retirement);
  // Reaping before the lease drains is a no-op.
  assert!(harness.manager.reap().expect("reap").is_empty());
  assert_eq!(harness.manager.installed().expect("installed").len(), 1);
  extra.release();
  let events = harness.manager.reap().expect("reap");
  assert!(events.iter().any(|event| event.code == "removed"));
  assert!(harness.manager.installed().expect("installed").is_empty());
  // Reaping again is idempotent.
  assert!(harness.manager.reap().expect("reap again").is_empty());
}

#[test]
fn a_stale_plan_from_another_manager_is_rejected() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let first = open_manager(
    directory.path(),
    &key,
    vec![package_dir.clone()],
    "state",
    None,
  );
  let second = open_manager(directory.path(), &key, vec![package_dir], "state", None);
  let stale = first
    .plan(Request::Install {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("plan");
  let fresh = second
    .plan(Request::Install {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("plan");
  second
    .execute(&fresh, Some(&Approval::grant(&fresh)))
    .expect("install");
  let error = first
    .execute(&stale, Some(&Approval::grant(&stale)))
    .expect_err("stale");
  assert_eq!(error.code(), "stale_plan");
  // A new plan from the first manager sees the other manager's install.
  assert_eq!(first.installed().expect("installed").len(), 1);
  assert_eq!(first.snapshot().expect("snapshot").len(), 1);
}

#[test]
fn a_busy_manager_rejects_reentrant_and_other_manager_mutations() {
  use std::sync::Condvar;
  struct GatedLifecycle {
    host: Arc<ArtifactHost>,
    gate: Arc<(Mutex<(bool, bool)>, Condvar)>,
  }
  impl PluginLifecycle for GatedLifecycle {
    fn activate(&self, request: ActivationRequest) -> Result<Box<dyn ActivePlugin>, ManagerError> {
      let (lock, condvar) = &*self.gate;
      let mut gate = lock.lock().expect("gate");
      gate.0 = true;
      condvar.notify_all();
      while !gate.1 {
        gate = condvar.wait(gate).expect("wait");
      }
      let lease = self
        .host
        .acquire(&request.id)
        .map_err(|error| ManagerError::Artifact(error.to_string()))?;
      Ok(Box::new(TestActive { lease }))
    }
  }
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let host = Arc::new(ArtifactHost::new(HostTrustPolicy::default()));
  let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
  let first = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: Arc::clone(&host),
    trust: TrustPolicy::signed(vec![trusted_key_from_pkcs8(&key, None).expect("trusted")]),
    sources: Sources {
      directories: vec![package_dir.clone()],
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::new(GatedLifecycle {
      host: Arc::clone(&host),
      gate: Arc::clone(&gate),
    }),
    config: None,
    events: None,
  })
  .expect("first manager");
  let second = open_manager(directory.path(), &key, vec![package_dir], "state", None);
  let plan = first
    .plan(Request::Install {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("plan install");
  first
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  let plan = first
    .plan(Request::Activate {
      id: "demo".into(),
      version: None,
    })
    .expect("plan activate");
  std::thread::scope(|scope| {
    let activation = scope.spawn(|| first.execute(&plan, Some(&Approval::grant(&plan))));
    {
      let (lock, condvar) = &*gate;
      let mut gate = lock.lock().expect("gate");
      while !gate.0 {
        gate = condvar.wait(gate).expect("wait");
      }
    }
    // Reentrant use of the same manager and a second manager on the same
    // root both observe the busy lock rather than racing state.
    let reentrant = first
      .plan(Request::Deactivate { id: "demo".into() })
      .expect_err("still activating");
    assert_eq!(reentrant.code(), "not_active");
    let busy = second
      .plan(Request::Deactivate { id: "demo".into() })
      .expect_err("still activating");
    assert_eq!(busy.code(), "not_active");
    let second_plan = second
      .plan(Request::Install {
        id: "demo".into(),
        version: Some("1.0.0".into()),
      })
      .expect("plan");
    let error = second
      .execute(&second_plan, Some(&Approval::grant(&second_plan)))
      .expect_err("busy");
    assert_eq!(error.code(), "busy");
    {
      let (lock, condvar) = &*gate;
      let mut gate = lock.lock().expect("gate");
      gate.1 = true;
      condvar.notify_all();
    }
    activation.join().expect("thread").expect("activate");
  });
  assert!(first.inspect("demo").expect("view").active);
}
#[test]
fn a_failed_update_keeps_the_previous_version_active_and_published() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let second_dir = directory.path().join("available").join("demo2");
  let mut second = manifest.clone();
  second.version = "2.0.0".parse().expect("version");
  write_package(&second_dir, &mut second, &key);
  let host = Arc::new(ArtifactHost::new(HostTrustPolicy::default()));
  let lifecycle = Arc::new(SwitchableLifecycle {
    host: Arc::clone(&host),
    fail: AtomicBool::new(false),
  });
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: Arc::clone(&host),
    trust: TrustPolicy::signed(vec![trusted_key_from_pkcs8(&key, None).expect("trusted")]),
    sources: Sources {
      directories: vec![package_dir, second_dir],
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::clone(&lifecycle) as Arc<dyn PluginLifecycle>,
    config: None,
    events: None,
  })
  .expect("manager");
  let plan = manager
    .plan(Request::Install {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("plan");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  let plan = manager
    .plan(Request::Activate {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("plan activate");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("activate");
  let before = manager.inspect("demo").expect("view");
  let before_generation = before.generation.expect("generation");
  lifecycle.fail.store(true, Ordering::SeqCst);
  let plan = manager
    .plan(Request::Update { id: "demo".into() })
    .expect("plan update");
  let error = manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect_err("update fails");
  assert_eq!(error.code(), "lifecycle");
  let view = manager.inspect("demo").expect("view");
  assert!(view.active);
  assert_eq!(view.current.as_deref(), Some("1.0.0"));
  assert_eq!(view.generation, Some(before_generation));
  let artifact_id = ArtifactId::new("demo".to_owned()).expect("artifact id");
  assert_eq!(
    host.published(&artifact_id),
    Some(fibrae_artifacts::ArtifactGeneration::from_u64(
      before_generation
    ))
  );
  // The failed version is installed but not current, so a retry is possible.
  assert!(view.installed.contains(&"2.0.0".to_owned()));
  assert!(!manager.installed().expect("installed").is_empty());
}
#[test]
fn invalid_configuration_edits_leave_the_file_unchanged_and_redact_diagnostics() {
  let harness = harness();
  let package_dir = harness.directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  manifest.config = Some(fibrae_config::Schema::Mapping {
    fields: vec![
      fibrae_config::Field::new(
        "port",
        fibrae_config::Schema::Integer {
          min: Some(1),
          max: Some(65535),
        },
      )
      .required(),
      fibrae_config::Field::new(
        "token",
        fibrae_config::Schema::String {
          min_len: None,
          max_len: None,
        },
      )
      .secret(),
    ],
    additional: fibrae_config::AdditionalFields::Deny,
  });
  write_package(&package_dir, &mut manifest, &harness.key);
  let config_dir = harness.directory.path().join("config-yaml");
  let store: Arc<dyn ConfigStore> = Arc::new(fibrae_yaml::YamlConfigStore::new(&config_dir));
  let manager = Manager::open(ManagerConfig {
    root: harness.directory.path().join("state-yaml"),
    host: Arc::clone(&harness.host),
    trust: TrustPolicy::signed(vec![
      trusted_key_from_pkcs8(&harness.key, None).expect("trusted"),
    ]),
    sources: Sources {
      directories: vec![package_dir],
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::new(TestLifecycle {
      host: Arc::clone(&harness.host),
    }),
    config: Some(store),
    events: None,
  })
  .expect("manager");
  let plan = manager
    .plan(Request::Install {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("plan");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  let plan = manager
    .plan(Request::Activate {
      id: "demo".into(),
      version: None,
    })
    .expect("plan activate");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("activate");
  fs::create_dir_all(&config_dir).expect("config dir");
  let path = config_dir.join("demo.yaml");
  let original = "# keep this comment\nport: 8080\ntoken: super-secret\n";
  fs::write(&path, original).expect("config");
  let error = manager
    .write_config(
      "demo",
      &[ConfigEdit::set(
        ConfigPath::key("port"),
        Value::Integer(70000),
      )],
    )
    .expect_err("out of range");
  assert_eq!(error.code(), "config");
  let message = error.to_string();
  assert!(!message.contains("super-secret"), "{message}");
  assert_eq!(fs::read_to_string(&path).expect("config"), original);
  // A missing required field is reported by path without echoing secrets.
  let error = manager
    .write_config("demo", &[ConfigEdit::remove(ConfigPath::key("port"))])
    .expect_err("required field missing");
  assert!(error.to_string().contains("port"), "{error}");
  assert!(!error.to_string().contains("super-secret"), "{error}");
  assert_eq!(fs::read_to_string(&path).expect("config"), original);
  let read = manager.read_config("demo").expect("read");
  assert_eq!(read.get(&ConfigPath::key("token")), Ok(&Value::Redacted));
  // History never contains configuration values.
  let history = serde_json::to_string(&manager.history()).expect("history json");
  assert!(!history.contains("super-secret"), "{history}");
  // A valid edit through the YAML store is saved with the comment intact.
  manager
    .write_config(
      "demo",
      &[ConfigEdit::set(
        ConfigPath::key("port"),
        Value::Integer(9090),
      )],
    )
    .expect("valid edit");
  let saved = fs::read_to_string(&path).expect("saved");
  assert!(saved.contains("# keep this comment"), "{saved}");
  assert!(saved.contains("port: 9090"), "{saved}");
}

#[test]
fn list_is_an_alias_for_snapshot() {
  let harness = harness();
  assert!(harness.manager.list().expect("list").is_empty());
  let plan = harness
    .manager
    .plan(Request::Install {
      id: "demo".into(),
      version: None,
    })
    .expect("plan");
  harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  assert_eq!(
    serde_json::to_value(harness.manager.list().expect("list")).expect("json"),
    serde_json::to_value(harness.manager.snapshot().expect("snapshot")).expect("json")
  );
}

#[test]
fn state_writes_keep_the_previous_generation_as_a_backup() {
  let harness = harness();
  let plan = harness
    .manager
    .plan(Request::Install {
      id: "demo".into(),
      version: None,
    })
    .expect("plan");
  harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  let state_root = harness.directory.path().join("state");
  let after_first = fs::read(state_root.join("state.json")).expect("state");
  // A second write moves the previous generation into the backup.
  let plan = harness
    .manager
    .plan(Request::Activate {
      id: "demo".into(),
      version: None,
    })
    .expect("plan activate");
  harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("activate");
  assert_eq!(
    fs::read(state_root.join("state.json.bak")).expect("backup"),
    after_first
  );
  let current: serde_json::Value =
    serde_json::from_slice(&fs::read(state_root.join("state.json")).expect("state"))
      .expect("state json");
  let backup: serde_json::Value =
    serde_json::from_slice(&fs::read(state_root.join("state.json.bak")).expect("backup"))
      .expect("backup json");
  assert_eq!(backup["revision"], 1);
  assert_eq!(current["revision"], 2);
}

#[test]
fn a_damaged_state_file_with_a_backup_requires_operator_recovery() {
  let harness = harness();
  let plan = harness
    .manager
    .plan(Request::Install {
      id: "demo".into(),
      version: None,
    })
    .expect("plan");
  harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  drop(harness.manager);
  let state_root = harness.directory.path().join("state");
  // The second operation creates a backup; the test then damages the current
  // file and reopens without a config store.
  let manager = open_manager(
    harness.directory.path(),
    &harness.key,
    Vec::new(),
    "state",
    None,
  );
  let plan = manager
    .plan(Request::Activate {
      id: "demo".into(),
      version: None,
    })
    .expect("plan activate");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("activate");
  drop(manager);
  fs::write(state_root.join("state.json"), b"not json").expect("damage");
  let error = Manager::open(ManagerConfig {
    root: state_root.clone(),
    host: Arc::clone(&harness.host),
    trust: TrustPolicy::signed(vec![
      trusted_key_from_pkcs8(&harness.key, None).expect("trusted"),
    ]),
    sources: Sources::new(),
    lifecycle: Arc::new(TestLifecycle {
      host: Arc::clone(&harness.host),
    }),
    config: None,
    events: None,
  })
  .err()
  .expect("recovery required");
  assert_eq!(error.code(), "recovery_required");
  assert!(error.to_string().contains("state.json.bak"), "{error}");
  // The backup itself still parses; restoring it is a manual operator step.
  let backup: serde_json::Value =
    serde_json::from_slice(&fs::read(state_root.join("state.json.bak")).expect("backup"))
      .expect("backup json");
  assert!(backup["revision"].as_u64().is_some());
}

#[test]
fn a_corrupt_journal_requires_recovery_instead_of_being_discarded() {
  let harness = harness();
  drop(harness.manager);
  let state_root = harness.directory.path().join("state");
  fs::create_dir_all(&state_root).expect("state dir");
  fs::write(state_root.join("journal.json"), b"not json").expect("journal");
  let error = Manager::open(ManagerConfig {
    root: state_root,
    host: Arc::clone(&harness.host),
    trust: TrustPolicy::signed(vec![
      trusted_key_from_pkcs8(&harness.key, None).expect("trusted"),
    ]),
    sources: Sources::new(),
    lifecycle: Arc::new(TestLifecycle {
      host: Arc::clone(&harness.host),
    }),
    config: None,
    events: None,
  })
  .err()
  .expect("recovery required");
  assert_eq!(error.code(), "recovery_required");
  assert!(error.to_string().contains("journal"), "{error}");
}

#[test]
fn a_cascade_removes_transitive_dependents_leaves_first() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let a_dir = directory.path().join("available").join("a");
  let b_dir = directory.path().join("available").join("b");
  let c_dir = directory.path().join("available").join("c");
  let mut a = manifest("a", "1.0.0");
  a.dependencies = vec![Dependency {
    id: "b".into(),
    requirement: "^1".into(),
  }];
  let mut b = manifest("b", "1.0.0");
  b.dependencies = vec![Dependency {
    id: "c".into(),
    requirement: "^1".into(),
  }];
  let mut c = manifest("c", "1.0.0");
  write_package(&a_dir, &mut a, &key);
  write_package(&b_dir, &mut b, &key);
  write_package(&c_dir, &mut c, &key);
  let manager = open_manager(
    directory.path(),
    &key,
    vec![a_dir, b_dir, c_dir],
    "state",
    None,
  );
  let plan = manager
    .plan(Request::Install {
      id: "a".into(),
      version: None,
    })
    .expect("plan");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  let error = manager
    .plan(Request::Uninstall {
      id: "c".into(),
      cascade: false,
    })
    .expect_err("transitive reverse dependents");
  assert_eq!(error.code(), "reverse_dependency");
  let message = error.to_string();
  assert!(message.contains("a"), "{message}");
  assert!(message.contains("b"), "{message}");
  let plan = manager
    .plan(Request::Uninstall {
      id: "c".into(),
      cascade: true,
    })
    .expect("cascade plan");
  let removed: Vec<&str> = plan
    .steps
    .iter()
    .filter_map(|step| match step {
      Step::Remove { id, .. } => Some(id.as_str()),
      _ => None,
    })
    .collect();
  assert_eq!(removed, ["a", "b", "c"]);
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("cascade");
  assert!(manager.installed().expect("installed").is_empty());
}

#[test]
fn activation_installs_a_missing_dependency_from_a_source() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let base_dir = directory.path().join("available").join("base");
  let root_dir = directory.path().join("available").join("root");
  let mut base = manifest("base", "1.0.0");
  write_package(&base_dir, &mut base, &key);
  let mut root = manifest("root", "1.0.0");
  root.dependencies = vec![Dependency {
    id: "base".into(),
    requirement: "^1".into(),
  }];
  write_package(&root_dir, &mut root, &key);
  let manager = open_manager(directory.path(), &key, vec![base_dir], "state", None);
  // Install the root directly so its dependency is not yet installed; the
  // source still offers it and activation must be able to fetch it.
  install_directly(&manager, &root_dir, &key);
  let plan = manager
    .plan(Request::Activate {
      id: "root".into(),
      version: Some("1.0.0".into()),
    })
    .expect("activate plan");
  assert!(
    plan.steps.iter().any(|step| matches!(
      step,
      Step::Install { id, .. } if id == "base"
    )),
    "{plan:?}"
  );
  let activated: Vec<&str> = plan
    .steps
    .iter()
    .filter_map(|step| match step {
      Step::Activate { id, .. } => Some(id.as_str()),
      _ => None,
    })
    .collect();
  assert_eq!(activated, ["base", "root"]);
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("activate with dependency");
  let view = manager.inspect("root").expect("view");
  assert!(view.active);
  assert!(manager.inspect("base").expect("base view").active);
}

#[test]
fn activation_prefers_an_installed_dependency_over_a_higher_source_version() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let base_dir = directory.path().join("available").join("base");
  let root_dir = directory.path().join("available").join("root");
  let mut base = manifest("base", "1.0.0");
  write_package(&base_dir, &mut base, &key);
  let mut root = manifest("root", "1.0.0");
  root.dependencies = vec![Dependency {
    id: "base".into(),
    requirement: "^1".into(),
  }];
  write_package(&root_dir, &mut root, &key);
  let manager = open_manager(
    directory.path(),
    &key,
    vec![base_dir.clone()],
    "state",
    None,
  );
  install_directly(&manager, &base_dir, &key);
  install_directly(&manager, &root_dir, &key);
  // A newer satisfying base appears in the source after installation.
  let newer_dir = directory.path().join("available").join("base2");
  let mut newer = manifest("base", "1.4.0");
  write_package(&newer_dir, &mut newer, &key);
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: manager.host().clone(),
    trust: TrustPolicy::signed(vec![trusted_key_from_pkcs8(&key, None).expect("trusted")]),
    sources: Sources {
      directories: vec![base_dir, newer_dir],
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::new(TestLifecycle {
      host: manager.host().clone(),
    }),
    config: None,
    events: None,
  })
  .expect("manager");
  let plan = manager
    .plan(Request::Activate {
      id: "root".into(),
      version: Some("1.0.0".into()),
    })
    .expect("activate plan");
  assert!(
    !plan.steps.iter().any(|step| matches!(
      step,
      Step::Install { id, .. } if id == "base"
    )),
    "{plan:?}"
  );
  assert!(
    plan.steps.iter().any(|step| matches!(
      step,
      Step::Activate { id, version } if id == "base" && version == "1.0.0"
    )),
    "{plan:?}"
  );
}

#[test]
fn an_interrupted_activation_journal_restores_the_previous_pointer() {
  let harness = harness();
  let second_dir = harness.directory.path().join("available").join("demo2");
  let mut second = manifest("demo", "2.0.0");
  write_package(&second_dir, &mut second, &harness.key);
  let manager = Manager::open(ManagerConfig {
    root: harness.directory.path().join("state-activation"),
    host: Arc::clone(&harness.host),
    trust: TrustPolicy::signed(vec![
      trusted_key_from_pkcs8(&harness.key, None).expect("trusted"),
    ]),
    sources: Sources {
      directories: vec![harness.package_dir.clone(), second_dir],
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::new(TestLifecycle {
      host: Arc::clone(&harness.host),
    }),
    config: None,
    events: None,
  })
  .expect("manager");
  for version in ["1.0.0", "2.0.0"] {
    let plan = manager
      .plan(Request::Install {
        id: "demo".into(),
        version: Some(version.into()),
      })
      .expect("install plan");
    manager
      .execute(&plan, Some(&Approval::grant(&plan)))
      .expect("install");
  }
  let plan = manager
    .plan(Request::Activate {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("activate plan");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("activate 1");
  let state_root = harness.directory.path().join("state-activation");
  let previous = fs::read_to_string(state_root.join("state.json")).expect("state");
  // Simulate an activation of 2.0.0 that wrote state and then died before
  // removing the journal.
  let plan = manager
    .plan(Request::Activate {
      id: "demo".into(),
      version: Some("2.0.0".into()),
    })
    .expect("activate plan 2");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("activate 2");
  let current: serde_json::Value =
    serde_json::from_str(&fs::read_to_string(state_root.join("state.json")).expect("state"))
      .expect("state json");
  assert_eq!(current["current"]["demo"], "2.0.0");
  fs::write(
    state_root.join("journal.json"),
    serde_json::json!({
      "previous": serde_json::from_str::<serde_json::Value>(&previous).expect("previous json"),
      "request": {"operation": "activate", "id": "demo", "version": "2.0.0"}
    })
    .to_string(),
  )
  .expect("journal");
  drop(manager);
  let recovered = Manager::open(ManagerConfig {
    root: state_root.clone(),
    host: Arc::clone(&harness.host),
    trust: TrustPolicy::signed(vec![
      trusted_key_from_pkcs8(&harness.key, None).expect("trusted"),
    ]),
    sources: Sources::new(),
    lifecycle: Arc::new(TestLifecycle {
      host: Arc::clone(&harness.host),
    }),
    config: None,
    events: None,
  })
  .expect("recover");
  let view = recovered.inspect("demo").expect("view");
  assert_eq!(view.current.as_deref(), Some("1.0.0"));
  assert!(!view.active, "runtime activation is not persisted");
  // The new package stays installed for retry.
  assert!(view.installed.contains(&"2.0.0".to_owned()));
  assert!(
    recovered
      .history()
      .iter()
      .any(|entry| entry.operation == "recover")
  );
}

#[test]
fn a_failed_rollback_activation_keeps_the_current_version_active() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let first_dir = directory.path().join("available").join("demo1");
  let mut first = manifest("demo", "1.0.0");
  write_package(&first_dir, &mut first, &key);
  let second_dir = directory.path().join("available").join("demo2");
  let mut second = manifest("demo", "2.0.0");
  write_package(&second_dir, &mut second, &key);
  let host = Arc::new(ArtifactHost::new(HostTrustPolicy::default()));
  let lifecycle = Arc::new(SwitchableLifecycle {
    host: Arc::clone(&host),
    fail: AtomicBool::new(false),
  });
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: Arc::clone(&host),
    trust: TrustPolicy::signed(vec![trusted_key_from_pkcs8(&key, None).expect("trusted")]),
    sources: Sources {
      directories: vec![first_dir, second_dir],
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::clone(&lifecycle) as Arc<dyn PluginLifecycle>,
    config: None,
    events: None,
  })
  .expect("manager");
  for version in ["1.0.0", "2.0.0"] {
    let plan = manager
      .plan(Request::Install {
        id: "demo".into(),
        version: Some(version.into()),
      })
      .expect("install plan");
    manager
      .execute(&plan, Some(&Approval::grant(&plan)))
      .expect("install");
  }
  let plan = manager
    .plan(Request::Activate {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    })
    .expect("activate 1");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("activate 1");
  let plan = manager
    .plan(Request::Update { id: "demo".into() })
    .expect("update");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("update");
  let before = manager.inspect("demo").expect("view");
  assert_eq!(before.current.as_deref(), Some("2.0.0"));
  lifecycle.fail.store(true, Ordering::SeqCst);
  let plan = manager
    .plan(Request::Rollback { id: "demo".into() })
    .expect("rollback plan");
  let error = manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect_err("rollback fails");
  assert_eq!(error.code(), "lifecycle");
  let view = manager.inspect("demo").expect("view");
  assert!(view.active);
  assert_eq!(view.current.as_deref(), Some("2.0.0"));
  assert_eq!(view.previous.as_deref(), Some("1.0.0"));
  assert_eq!(view.generation, before.generation);
  let artifact_id = ArtifactId::new("demo".to_owned()).expect("artifact id");
  assert_eq!(
    host.published(&artifact_id),
    Some(fibrae_artifacts::ArtifactGeneration::from_u64(
      before.generation.expect("generation")
    ))
  );
}

#[test]
fn a_crafted_plan_cannot_remove_the_active_version() {
  let harness = harness();
  let plan = harness
    .manager
    .plan(Request::Install {
      id: "demo".into(),
      version: None,
    })
    .expect("plan");
  harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  let plan = harness
    .manager
    .plan(Request::Activate {
      id: "demo".into(),
      version: None,
    })
    .expect("activate plan");
  harness
    .manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("activate");
  let crafted = fibrae_manager::Plan {
    id: "crafted".into(),
    revision: harness.manager.revision(),
    request: Request::Uninstall {
      id: "demo".into(),
      cascade: false,
    },
    steps: vec![Step::Remove {
      id: "demo".into(),
      version: "1.0.0".into(),
    }],
    packages: Vec::new(),
    confirmations: vec![Confirmation::RemovePackage],
    warnings: Vec::new(),
  };
  let error = harness
    .manager
    .execute(&crafted, Some(&Approval::grant(&crafted)))
    .expect_err("active removal");
  assert_eq!(error.code(), "current_package");
  let view = harness.manager.inspect("demo").expect("view");
  assert!(view.active);
  assert!(view.installed.contains(&"1.0.0".to_owned()));
}

#[test]
fn a_cascade_handles_dependents_with_diamond_shapes() {
  // d depends on b and c; b and c both depend on a. Removing a with cascade
  // must remove d first, then b and c, then a.
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let mut dirs = Vec::new();
  let mut a = manifest("a", "1.0.0");
  write_package(&directory.path().join("available").join("a"), &mut a, &key);
  dirs.push(directory.path().join("available").join("a"));
  for (id, dependency) in [("b", "a"), ("c", "a")] {
    let mut package = manifest(id, "1.0.0");
    package.dependencies = vec![Dependency {
      id: dependency.into(),
      requirement: "^1".into(),
    }];
    let dir = directory.path().join("available").join(id);
    write_package(&dir, &mut package, &key);
    dirs.push(dir);
  }
  let mut d = manifest("d", "1.0.0");
  d.dependencies = vec![
    Dependency {
      id: "b".into(),
      requirement: "^1".into(),
    },
    Dependency {
      id: "c".into(),
      requirement: "^1".into(),
    },
  ];
  let d_dir = directory.path().join("available").join("d");
  write_package(&d_dir, &mut d, &key);
  dirs.push(d_dir);
  let manager = open_manager(directory.path(), &key, dirs, "state", None);
  let plan = manager
    .plan(Request::Install {
      id: "d".into(),
      version: None,
    })
    .expect("install plan");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  let plan = manager
    .plan(Request::Uninstall {
      id: "a".into(),
      cascade: true,
    })
    .expect("cascade plan");
  let removed: Vec<&str> = plan
    .steps
    .iter()
    .filter_map(|step| match step {
      Step::Remove { id, .. } => Some(id.as_str()),
      _ => None,
    })
    .collect();
  assert_eq!(removed, ["d", "b", "c", "a"]);
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("cascade");
  assert!(manager.installed().expect("installed").is_empty());
}

#[test]
fn concurrent_installs_from_two_managers_leave_one_consistent_package() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(&package_dir, &mut manifest, &key);
  let first = open_manager(
    directory.path(),
    &key,
    vec![package_dir.clone()],
    "state",
    None,
  );
  let second = open_manager(directory.path(), &key, vec![package_dir], "state", None);
  let first_plan = first
    .plan(Request::Install {
      id: "demo".into(),
      version: None,
    })
    .expect("first plan");
  let second_plan = second
    .plan(Request::Install {
      id: "demo".into(),
      version: None,
    })
    .expect("second plan");
  let (first_result, second_result) = std::thread::scope(|scope| {
    let first = scope.spawn(|| first.execute(&first_plan, Some(&Approval::grant(&first_plan))));
    let second = scope.spawn(|| second.execute(&second_plan, Some(&Approval::grant(&second_plan))));
    (
      first.join().expect("first thread"),
      second.join().expect("second thread"),
    )
  });
  // One install wins. The other either observes the lock or the stale
  // revision, and never leaves a second record or a partial state file.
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
  assert!(
    matches!(loser.code(), "busy" | "stale_plan"),
    "{}",
    loser.code()
  );
  assert_eq!(first.installed().expect("installed").len(), 1);
  let state: serde_json::Value =
    serde_json::from_slice(&fs::read(directory.path().join("state/state.json")).expect("state"))
      .expect("state json");
  assert_eq!(state["history"].as_array().expect("history").len(), 1);
}

#[test]
fn activation_is_refused_when_the_lifecycle_holds_no_lease() {
  struct NoLeaseLifecycle;
  impl PluginLifecycle for NoLeaseLifecycle {
    fn activate(&self, _request: ActivationRequest) -> Result<Box<dyn ActivePlugin>, ManagerError> {
      Ok(Box::new(NoLeaseActive))
    }
  }
  struct NoLeaseActive;
  impl ActivePlugin for NoLeaseActive {
    fn deactivate(self: Box<Self>) -> Result<(), ManagerError> {
      Ok(())
    }
  }
  let harness = harness();
  let manager = Manager::open(ManagerConfig {
    root: harness.directory.path().join("state-no-lease"),
    host: Arc::clone(&harness.host),
    trust: TrustPolicy::signed(vec![
      trusted_key_from_pkcs8(&harness.key, None).expect("trusted"),
    ]),
    sources: Sources {
      directories: vec![harness.package_dir.clone()],
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::new(NoLeaseLifecycle),
    config: None,
    events: None,
  })
  .expect("manager");
  let plan = manager
    .plan(Request::Install {
      id: "demo".into(),
      version: None,
    })
    .expect("plan");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  let plan = manager
    .plan(Request::Activate {
      id: "demo".into(),
      version: None,
    })
    .expect("activate plan");
  let error = manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect_err("no lease");
  assert_eq!(error.code(), "lifecycle");
  assert!(error.to_string().contains("lease"), "{error}");
  let view = manager.inspect("demo").expect("view");
  assert!(!view.active);
  assert_eq!(view.current, None);
  // The failed generation was retired and is not published; the host keeps
  // the record for audit but exposes no active generation.
  let artifact_id = ArtifactId::new("demo".to_owned()).expect("artifact id");
  assert_eq!(harness.host.published(&artifact_id), None);
  let generations = harness.host.generations(&artifact_id);
  assert_eq!(generations.len(), 1);
  assert_eq!(generations[0].1, ArtifactState::Retired);
  assert_eq!(generations[0].2, 0);
}

#[test]
fn a_configuration_journal_never_persists_edit_values() {
  let directory = tempfile::tempdir().expect("tempdir");
  let key = generate_signing_key().expect("key");
  let package_dir = directory.path().join("available").join("demo");
  let mut manifest = manifest("demo", "1.0.0");
  manifest.config = Some(config_schema());
  write_package(&package_dir, &mut manifest, &key);
  let store = Arc::new(FakeStore::default());
  let host = Arc::new(ArtifactHost::new(HostTrustPolicy::default()));
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: Arc::clone(&host),
    trust: TrustPolicy::signed(vec![trusted_key_from_pkcs8(&key, None).expect("trusted")]),
    sources: Sources {
      directories: vec![package_dir],
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::new(TestLifecycle { host }),
    config: Some(store as Arc<dyn ConfigStore>),
    events: None,
  })
  .expect("manager");
  let plan = manager
    .plan(Request::Install {
      id: "demo".into(),
      version: None,
    })
    .expect("plan");
  manager
    .execute(&plan, Some(&Approval::grant(&plan)))
    .expect("install");
  manager
    .write_config(
      "demo",
      &[
        ConfigEdit::set(ConfigPath::key("port"), Value::Integer(8080)),
        ConfigEdit::set(
          ConfigPath::key("token"),
          Value::String("journal-secret".into()),
        ),
      ],
    )
    .expect("write");
  // The journal is removed after a successful write and never contained the
  // secret while it existed.
  assert!(!directory.path().join("state/journal.json").exists());
  let state = fs::read_to_string(directory.path().join("state/state.json")).expect("state");
  assert!(!state.contains("journal-secret"), "{state}");
  // A failed configuration plan leaves no journal behind.
  let _ = manager.plan(Request::Configure {
    id: "demo".into(),
    edits: vec![ConfigEdit::set(
      ConfigPath::key("port"),
      Value::Integer(70000),
    )],
  });
  assert!(!directory.path().join("state/journal.json").exists());
}
