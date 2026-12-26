//! Headless manager example.
//!
//! The example builds signed local packages from the artifact fixture and runs
//! the full manager lifecycle twice: once with the KDL configuration store and
//! once with the YAML configuration store. Each run installs a package with a
//! dependency, activates it, reads and plans a configuration change, updates,
//! rolls back, and uninstalls, printing scan results, plans, approvals,
//! reports, events, and history. The example returns a serializable view model
//! showing how a future UI would consume snapshots, plans, and events. It uses
//! no UI toolkit.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fibrae_abi::AbiDescriptor;
use fibrae_artifacts::{ArtifactHost, TrustPolicy as HostTrustPolicy};
use fibrae_config::{AdditionalFields, ConfigEdit, ConfigPath, ConfigStore, Field, Schema, Value};
use fibrae_distribution::{
  Dependency, Manifest, Metadata, Payload, Sources, TrustPolicy, digest_bytes,
  generate_signing_key, sign_manifest, trusted_key_from_pkcs8,
};
use fibrae_manager::{
  ActivationRequest, ActivePlugin, Approval, Event, HistoryEntry, Manager, ManagerConfig,
  ManagerError, Plan, PluginLifecycle, PluginView, Request, ScannedPackage,
};
use serde::Serialize;

fn main() {
  if let Err(error) = run() {
    eprintln!("example failed: {error}");
    std::process::exit(1);
  }
}

/// The configuration format exercised by one run.
#[derive(Clone, Copy)]
enum Format {
  Kdl,
  Yaml,
}

impl Format {
  fn label(self) -> &'static str {
    match self {
      Self::Kdl => "kdl",
      Self::Yaml => "yaml",
    }
  }

  fn extension(self) -> &'static str {
    match self {
      Self::Kdl => "kdl",
      Self::Yaml => "yaml",
    }
  }

  fn store(self, root: &Path) -> Arc<dyn ConfigStore> {
    match self {
      Self::Kdl => Arc::new(fibrae_kdl::KdlConfigStore::new(root)),
      Self::Yaml => Arc::new(fibrae_yaml::YamlConfigStore::new(root)),
    }
  }

  fn seed(self, directory: &Path, id: &str) -> Result<(), Box<dyn Error>> {
    fs::create_dir_all(directory)?;
    let contents = match self {
      Self::Kdl => "// user comment\nport 8080\ntoken super-secret\n",
      Self::Yaml => "# user comment\nport: 8080\ntoken: super-secret\n",
    };
    fs::write(
      directory.join(format!("{id}.{}", self.extension())),
      contents,
    )?;
    Ok(())
  }
}

/// A serializable view of one run, as a future UI would consume it.
#[derive(Serialize)]
struct ViewModel {
  format: &'static str,
  scanned: Vec<ScannedPackage>,
  snapshots: Vec<PluginView>,
  plans: Vec<Plan>,
  events: Vec<Event>,
  history: Vec<HistoryEntry>,
}

fn run() -> Result<(), Box<dyn Error>> {
  let directory = tempfile::tempdir()?;
  let mut views = Vec::new();
  for format in [Format::Kdl, Format::Yaml] {
    views.push(run_with_store(directory.path(), format)?);
  }
  println!("serializable view model (KDL run):");
  println!("{}", serde_json::to_string_pretty(&views[0])?);
  Ok(())
}

fn run_with_store(directory: &Path, format: Format) -> Result<ViewModel, Box<dyn Error>> {
  let root = directory.join(format.label());
  let available = root.join("available");
  let key = generate_signing_key()?;
  write_package(
    &available.join("base"),
    manifest("base", "1.0.0", None)?,
    &key,
  )?;
  write_package(
    &available.join("demo"),
    manifest("demo", "1.0.0", Some(dependency_on_base()))?,
    &key,
  )?;
  write_package(
    &available.join("demo2"),
    manifest("demo", "2.0.0", Some(dependency_on_base()))?,
    &key,
  )?;
  let config_dir = root.join("config");
  format.seed(&config_dir, "demo")?;
  let host = Arc::new(ArtifactHost::new(HostTrustPolicy::default()));
  let manager = Manager::open(ManagerConfig {
    root: root.join("state"),
    host: Arc::clone(&host),
    trust: TrustPolicy::signed(vec![trusted_key_from_pkcs8(&key, Some("example".into()))?]),
    sources: Sources {
      directories: vec![
        available.join("base"),
        available.join("demo"),
        available.join("demo2"),
      ],
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::new(ExampleLifecycle {
      host: Arc::clone(&host),
    }),
    config: Some(format.store(&config_dir)),
    events: None,
  })?;

  let mut view = ViewModel {
    format: format.label(),
    scanned: Vec::new(),
    snapshots: Vec::new(),
    plans: Vec::new(),
    events: Vec::new(),
    history: Vec::new(),
  };

  println!("== {} configuration store ==", format.label());
  view.scanned = manager.scan_sources()?;
  for package in &view.scanned {
    println!(
      "scan: {} {} from {:?} (allowed: {}, abi: {}, signature: {}, dependencies: {:?})",
      package.id,
      package.version,
      package.source,
      package.allowed,
      package.abi_ok,
      package.report.signature,
      package.dependency_status
    );
  }
  println!(
    "reports: {:?}",
    view.scanned.iter().map(|p| &p.report).collect::<Vec<_>>()
  );

  // Install resolves and installs the base dependency first.
  plan_and_execute(
    &manager,
    Request::Install {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    },
    &mut view,
  )?;
  plan_and_execute(
    &manager,
    Request::Activate {
      id: "demo".into(),
      version: Some("1.0.0".into()),
    },
    &mut view,
  )?;
  let read = manager.read_config("demo")?;
  println!("read config (redacted): {}", serde_json::to_string(&read)?);

  // Configuration changes are planned and approved like any other operation.
  plan_and_execute(
    &manager,
    Request::Configure {
      id: "demo".into(),
      edits: vec![ConfigEdit::set(
        ConfigPath::key("port"),
        Value::Integer(9090),
      )],
    },
    &mut view,
  )?;
  // Direct writes use the same store and validation; the result is redacted.
  let written = manager.write_config(
    "demo",
    &[ConfigEdit::set(
      ConfigPath::key("token"),
      Value::String("updated-secret".into()),
    )],
  )?;
  println!(
    "write config (redacted): {}",
    serde_json::to_string(&written)?
  );
  // The saved file still contains the user's comment and the new value; the
  // example does not print it because it holds the secret token.
  let saved = fs::read_to_string(config_dir.join(format!("demo.{}", format.extension())))?;
  println!(
    "saved config retains the user comment: {}",
    saved.contains("user comment")
  );

  plan_and_execute(&manager, Request::Update { id: "demo".into() }, &mut view)?;
  plan_and_execute(&manager, Request::Rollback { id: "demo".into() }, &mut view)?;
  view.snapshots = manager.list()?;
  for snapshot in &view.snapshots {
    println!("snapshot: {snapshot:?}");
  }
  plan_and_execute(
    &manager,
    Request::Uninstall {
      id: "demo".into(),
      cascade: false,
    },
    &mut view,
  )?;
  plan_and_execute(
    &manager,
    Request::Uninstall {
      id: "base".into(),
      cascade: false,
    },
    &mut view,
  )?;
  view.snapshots = manager.list()?;
  view.history = manager.history();
  println!("history: {}", serde_json::to_string(&view.history)?);
  Ok(view)
}

fn plan_and_execute(
  manager: &Manager,
  request: Request,
  view: &mut ViewModel,
) -> Result<(), Box<dyn Error>> {
  let plan = manager.plan(request)?;
  println!(
    "plan {} ({} step(s), warnings: {:?})",
    plan.id,
    plan.steps.len(),
    plan.warnings
  );
  println!("steps: {:?}", plan.steps);
  println!("packages: {:?}", plan.packages);
  println!("requires confirmations: {:?}", plan.confirmations);
  // The host would obtain consent here; the example grants every confirmation.
  let approval = Approval::grant(&plan);
  println!("approval: {approval:?}");
  let result = manager.execute(&plan, Some(&approval))?;
  for event in &result.events {
    println!("event {} {}: {}", event.code, event.id, event.message);
  }
  view.events.extend(result.events);
  view.history.extend(result.history);
  view.plans.push(plan);
  Ok(())
}

fn dependency_on_base() -> Vec<Dependency> {
  vec![Dependency {
    id: "base".into(),
    requirement: "^1".into(),
  }]
}

fn config_schema() -> Schema {
  Schema::Mapping {
    fields: vec![
      Field::new(
        "port",
        Schema::Integer {
          min: Some(1),
          max: Some(65535),
        },
      )
      .required(),
      Field::new(
        "token",
        Schema::String {
          min_len: None,
          max_len: None,
        },
      )
      .required()
      .secret(),
      Field::new(
        "display_name",
        Schema::String {
          min_len: None,
          max_len: None,
        },
      )
      .protected(),
    ],
    additional: AdditionalFields::Deny,
  }
}

fn manifest(
  id: &str,
  version: &str,
  dependencies: Option<Vec<Dependency>>,
) -> Result<Manifest, Box<dyn Error>> {
  Ok(Manifest {
    schema_version: 1,
    id: id.into(),
    version: version.parse()?,
    abi: AbiDescriptor {
      version: AbiDescriptor::CURRENT,
      interface: "fibrae.example".into(),
      target: std::env::consts::ARCH.into(),
      pointer_width: usize::BITS as u16,
    },
    entries: vec!["entry".into()],
    capabilities: vec!["example".into()],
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
    config: (id == "demo").then(config_schema),
  })
}

struct ExampleLifecycle {
  host: Arc<ArtifactHost>,
}

struct ExampleActive {
  lease: fibrae_artifacts::ArtifactLease,
}

impl ActivePlugin for ExampleActive {
  fn deactivate(self: Box<Self>) -> Result<(), ManagerError> {
    self.lease.release();
    Ok(())
  }
}

impl PluginLifecycle for ExampleLifecycle {
  fn activate(&self, request: ActivationRequest) -> Result<Box<dyn ActivePlugin>, ManagerError> {
    let lease = self
      .host
      .acquire(&request.id)
      .map_err(|error| ManagerError::Artifact(error.to_string()))?;
    Ok(Box::new(ExampleActive { lease }))
  }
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
