//! Manager lifecycle tests with the real cdylib fixture.

#![expect(clippy::expect_used, reason = "test assertions use expect")]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fibrae_abi::AbiDescriptor;
use fibrae_artifacts::{ArtifactHost, ArtifactState, TrustPolicy as HostTrustPolicy};
use fibrae_config::{ConfigBinding, ConfigEdit, ConfigPath, ConfigStore, Value};
use fibrae_distribution::{
  Dependency, Manifest, Metadata, Payload, Sources, TrustPolicy, digest_bytes,
  generate_signing_key, sign_manifest, trusted_key_from_pkcs8,
};
use fibrae_manager::{
  ActivationRequest, ActivePlugin, Approval, Confirmation, Manager, ManagerConfig, ManagerError,
  PluginLifecycle, Request,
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
  fs::create_dir_all(directory).expect("package dir");
  let payload = fs::read(fixture_path()).expect("fixture");
  manifest.payload.digest = digest_bytes(&payload);
  manifest.payload.size = payload.len() as u64;
  fs::write(directory.join("payload.so"), &payload).expect("payload");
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
  assert_eq!(
    read.get(&ConfigPath::key("token")),
    Ok(&Value::String("<redacted>".into()))
  );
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
