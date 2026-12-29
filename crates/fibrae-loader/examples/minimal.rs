//! Minimal dynamic-only loader host.
//!
//! The example embeds no business providers. It builds a signed local package
//! around the native test fixture, registers the artifact with a loader, feeds
//! it one plugin configuration, prints the plugin views and status, and then
//! removes the artifact to release its code handle. It is the loader-side
//! counterpart to a full binary: the same configuration format and plugin
//! descriptors, but only dynamic artifacts.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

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
  DynamicArtifactRegistration, EffectiveConfigurations, Loader, LoaderConfig, PluginConfigInput,
};

fn main() {
  if let Err(error) = run() {
    eprintln!("example failed: {error}");
    std::process::exit(1);
  }
}

fn run() -> Result<(), Box<dyn Error>> {
  let directory = tempfile::tempdir()?;
  let key = generate_signing_key()?;
  let package_dir = directory.path().join("available").join("demo");
  let manifest = demo_manifest()?;
  write_package(&package_dir, manifest, &key)?;
  let host = Arc::new(ArtifactHost::new(HostTrustPolicy::local_same_user()));
  let mut loader = Loader::new(LoaderConfig {
    host: Arc::clone(&host),
    kernel: None,
    builtins: Vec::new(),
  });
  loader.register_dynamic_artifact(registration(&package_dir, &key)?);
  // One singleton configuration: the provider receives its effective value.
  let mut configurations = EffectiveConfigurations::new();
  configurations.insert(
    PluginId::parse("demo.alpha")?,
    PluginConfigInput::Value(GenericValue::Mapping(vec![(
      "label".to_owned(),
      GenericValue::String("minimal".into()),
    )])),
  );
  let report = loader.reconcile(&configurations);
  for outcome in &report.outcomes {
    println!(
      "outcome {}: {:?} {:?}",
      outcome.plugin_id, outcome.action, outcome.status
    );
  }
  for view in loader.plugin_views() {
    println!(
      "plugin {}: status {:?}, effective provider {:?}",
      view.plugin_id, view.status, view.effective_provider
    );
  }
  for artifact in loader.artifacts() {
    println!(
      "artifact {} {}: {} code handle(s), loaded={}",
      artifact.id, artifact.version, artifact.code_handles, artifact.loaded
    );
  }
  // Removing the artifact releases its providers and code handle.
  let status = loader.remove_dynamic_artifact(&ArtifactId::new("demo")?);
  println!(
    "removed artifact: {} code handle(s), release_failed={}, complete={}",
    status.code_handles,
    status.release_failed,
    status.complete()
  );
  let report = loader.reconcile(&EffectiveConfigurations::new());
  for outcome in &report.outcomes {
    println!("after removal {}: {:?}", outcome.plugin_id, outcome.status);
  }
  assert_eq!(host.handles(&ArtifactId::new("demo")?), 0);
  Ok(())
}

fn demo_manifest() -> Result<Manifest, Box<dyn Error>> {
  Ok(Manifest {
    schema_version: SCHEMA_VERSION,
    id: "demo".into(),
    version: "1.0.0".parse()?,
    abi: AbiDescriptor {
      version: AbiDescriptor::CURRENT,
      interface: "fibrae.fixture".to_owned(),
      target: std::env::consts::ARCH.to_owned(),
      pointer_width: usize::BITS as u16,
    },
    dependencies: Vec::new(),
    conflicts: Vec::new(),
    payload: Payload {
      file: "payload.so".into(),
      digest: String::new(),
      size: 0,
    },
    metadata: Metadata::default(),
    plugins: vec![PluginManifest {
      id: PluginId::parse("demo.alpha")?,
      node_kind: NodeKind::Singleton,
      provider_entry: "fibrae_provider_v1_alpha".into(),
      schema: behavior_schema(),
      dependencies: Vec::new(),
      conflicts: Vec::new(),
      update_mode: UpdateMode::Reload,
    }],
  })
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

fn fixture_path() -> Result<PathBuf, Box<dyn Error>> {
  let names = [
    "libfibrae_artifacts_test_fixture.so",
    "libfibrae_artifacts_test_fixture.dylib",
    "fibrae_artifacts_test_fixture.dll",
  ];
  // The example binary lives under target/<profile>/examples; the fixture
  // cdylib is under target/<profile> or target/<profile>/deps. The workspace
  // target directory is checked too, since a custom target dir may be set.
  let mut roots: Vec<PathBuf> = Vec::new();
  let mut directory = std::env::current_exe()?;
  for _ in 0..3 {
    if !directory.pop() {
      break;
    }
    roots.push(directory.clone());
  }
  let workspace_target = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    .parent()
    .and_then(Path::parent)
    .map(|root| root.join("target"));
  if let Some(target) = workspace_target {
    roots.push(target.join("debug"));
    roots.push(target.join("release"));
  }
  for root in roots {
    for name in names {
      for candidate in [root.join(name), root.join("deps").join(name)] {
        if candidate.exists() {
          return Ok(candidate);
        }
      }
    }
  }
  Err("artifact fixture not built; run `cargo build -p fibrae-artifacts-test-fixture`".into())
}

fn write_package(
  directory: &Path,
  mut manifest: Manifest,
  key: &[u8],
) -> Result<(), Box<dyn Error>> {
  fs::create_dir_all(directory)?;
  let payload = fs::read(fixture_path()?)?;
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

fn registration(
  directory: &Path,
  key: &[u8],
) -> Result<DynamicArtifactRegistration, Box<dyn Error>> {
  let package = read_local_package(directory)?;
  let policy = TrustPolicy::signed(vec![trusted_key_from_pkcs8(key, Some("example".into()))?]);
  let report = verify_local_package(&package, &policy)?;
  Ok(DynamicArtifactRegistration {
    manifest: package.manifest,
    payload_path: directory.join("payload.so"),
    source: fibrae_artifacts::ArtifactSource {
      path: Some(directory.join("payload.so")),
      digest: Some(report.payload_digest),
      user_authorized: true,
    },
  })
}
