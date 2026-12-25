//! Headless manager example.
//!
//! The example builds a signed local package from the artifact fixture,
//! composes a manager with a real artifact host and a host lifecycle adapter,
//! and prints scan, plan, approval, execution, snapshot, and history output.
//! It uses no UI toolkit.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fibrae_abi::AbiDescriptor;
use fibrae_artifacts::{ArtifactHost, TrustPolicy as HostTrustPolicy};
use fibrae_distribution::{
  Manifest, Metadata, Payload, Sources, TrustPolicy, digest_bytes, generate_signing_key,
  sign_manifest, trusted_key_from_pkcs8,
};
use fibrae_manager::{
  ActivationRequest, ActivePlugin, Approval, Manager, ManagerConfig, ManagerError, PluginLifecycle,
  Request,
};

fn main() {
  if let Err(error) = run() {
    eprintln!("example failed: {error}");
    std::process::exit(1);
  }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
  let directory = tempfile::tempdir()?;
  let package_dir = directory.path().join("available").join("demo");
  fs::create_dir_all(&package_dir)?;
  let key = generate_signing_key()?;
  let manifest = Manifest {
    schema_version: 1,
    id: "demo".into(),
    version: "1.0.0".parse()?,
    abi: AbiDescriptor {
      version: AbiDescriptor::CURRENT,
      interface: "fibrae.example".into(),
      target: std::env::consts::ARCH.into(),
      pointer_width: usize::BITS as u16,
    },
    entries: vec!["entry".into()],
    capabilities: vec!["example".into()],
    dependencies: Vec::new(),
    conflicts: Vec::new(),
    payload: Payload {
      file: "payload.so".into(),
      digest: String::new(),
      size: 0,
    },
    metadata: Metadata {
      display_name: Some("Example plugin".into()),
      description: Some("Headless manager example".into()),
    },
    config: None,
  };
  write_package(&package_dir, manifest, &key)?;

  let host = Arc::new(ArtifactHost::new(HostTrustPolicy::default()));
  let manager = Manager::open(ManagerConfig {
    root: directory.path().join("state"),
    host: Arc::clone(&host),
    trust: TrustPolicy::signed(vec![trusted_key_from_pkcs8(&key, Some("example".into()))?]),
    sources: Sources {
      directories: vec![package_dir],
      registries: Vec::new(),
      fetcher: None,
    },
    lifecycle: Arc::new(ExampleLifecycle {
      host: Arc::clone(&host),
    }),
    config: None,
    events: None,
  })?;

  let scanned = manager.scan_sources()?;
  for package in &scanned {
    println!(
      "scan: {} {} from {:?} (allowed: {}, abi: {}, dependencies: {:?})",
      package.id,
      package.version,
      package.source,
      package.allowed,
      package.abi_ok,
      package.dependency_status
    );
  }
  let plan = manager.plan(Request::Install {
    id: "demo".into(),
    version: None,
  })?;
  println!(
    "plan {} ({} step(s), warnings: {:?})",
    plan.id,
    plan.steps.len(),
    plan.warnings
  );
  println!("requires confirmations: {:?}", plan.confirmations);
  manager.execute(&plan, Some(&Approval::grant(&plan)))?;

  let plan = manager.plan(Request::Activate {
    id: "demo".into(),
    version: None,
  })?;
  println!("activation requires: {:?}", plan.confirmations);
  let result = manager.execute(&plan, Some(&Approval::grant(&plan)))?;
  println!("events: {:?}", result.events);
  for view in manager.snapshot()? {
    println!("view: {view:?}");
  }

  let plan = manager.plan(Request::Deactivate { id: "demo".into() })?;
  manager.execute(&plan, Some(&Approval::grant(&plan)))?;
  let plan = manager.plan(Request::Uninstall {
    id: "demo".into(),
    cascade: false,
  })?;
  manager.execute(&plan, Some(&Approval::grant(&plan)))?;
  println!("history: {:?}", manager.history());
  Ok(())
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
) -> Result<(), Box<dyn std::error::Error>> {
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
