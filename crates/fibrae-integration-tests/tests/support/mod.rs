//! Shared support for the highest-seam integration tests: fixture discovery,
//! local signed package building, a built-in provider, and KDL configuration
//! tree helpers.

#![allow(dead_code)]
#![expect(clippy::expect_used, reason = "test support asserts on fixture data")]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use fibrae_abi::{AbiDescriptor, ArtifactId, GenericValue};
use fibrae_artifacts::{ArtifactHost, TrustPolicy as HostTrustPolicy};
use fibrae_config::{
  AdditionalFields, FieldSchema, NodeKind, PluginId, PluginSchema, UpdateMode, Value, ValueSchema,
};
use fibrae_distribution::{
  Manifest, Metadata, Payload, PluginManifest, SCHEMA_VERSION, Sources, TrustPolicy, digest_bytes,
  generate_signing_key, sign_manifest, trusted_key_from_pkcs8,
};
use fibrae_loader::{
  BuiltinArtifact, BuiltinPlugin, Provider, ProviderError, ProviderHost, ProviderInstance,
  ProviderObservation,
};

/// The artifact ID of the real multi-plugin cdylib fixture package.
pub const FIXTURE_ARTIFACT: &str = "fixture";
/// The plugin IDs supplied by the fixture artifact.
pub const ALPHA: &str = "fixture.alpha";
/// The dictionary plugin supplied by the fixture artifact.
pub const BETA: &str = "fixture.beta";
/// The array plugin supplied by the fixture artifact.
pub const GAMMA: &str = "fixture.gamma";
/// The artifact ID of the built-in provider.
pub const BUILTIN_ARTIFACT: &str = "builtin-demo";

/// Locate the built multi-plugin cdylib fixture next to the test executable.
pub fn fixture_path() -> PathBuf {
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

/// The host ABI descriptor the fixture is built for.
pub fn abi() -> AbiDescriptor {
  AbiDescriptor {
    version: AbiDescriptor::CURRENT,
    interface: "fibrae.fixture".to_owned(),
    target: std::env::consts::ARCH.to_owned(),
    pointer_width: usize::BITS as u16,
  }
}

/// A string field with a default.
pub fn string_field(name: &str, default: &str) -> FieldSchema {
  FieldSchema::new(
    name,
    ValueSchema::String {
      min_len: None,
      max_len: None,
    },
  )
  .with_default(Value::String(default.into()))
}

/// A secret string field with a default.
pub fn secret_field(name: &str, default: &str) -> FieldSchema {
  string_field(name, default).secret()
}

/// A boolean field with a default.
pub fn bool_field(name: &str, default: bool) -> FieldSchema {
  FieldSchema::new(name, ValueSchema::Bool).with_default(Value::Bool(default))
}

/// An integer field with a default.
pub fn int_field(name: &str, default: i64) -> FieldSchema {
  FieldSchema::new(
    name,
    ValueSchema::Integer {
      min: None,
      max: None,
    },
  )
  .with_default(Value::Integer(default))
}

/// The fixture provider behavior schema plus a secret field.
///
/// The fixture reads `label`, `enabled`, `fail_reload`, `fail_configure`,
/// `fail_release`, `restart_required`, `new_ready_after`, and
/// `old_ready_after`; the secret field exercises masking and raw placeholders.
pub fn fixture_schema() -> PluginSchema {
  PluginSchema::new(
    vec![
      string_field("label", "default"),
      secret_field("token", "default-token"),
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

/// Parse a plugin ID.
pub fn plugin_id(id: &str) -> PluginId {
  PluginId::parse(id).expect("valid plugin ID")
}

/// One plugin manifest with the fixture behavior schema.
pub fn plugin_manifest(
  id: &str,
  node_kind: NodeKind,
  provider_entry: &str,
  update_mode: UpdateMode,
) -> PluginManifest {
  PluginManifest {
    id: plugin_id(id),
    node_kind,
    provider_entry: provider_entry.into(),
    schema: fixture_schema(),
    dependencies: Vec::new(),
    conflicts: Vec::new(),
    update_mode,
  }
}

/// A manifest for the real three-plugin fixture artifact.
pub fn fixture_manifest(version: &str, ready_after: i64) -> Manifest {
  let schema = PluginSchema::new(
    vec![
      string_field("label", "default"),
      secret_field("token", "default-token"),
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
  let mut manifest = Manifest {
    schema_version: SCHEMA_VERSION,
    id: FIXTURE_ARTIFACT.into(),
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
    plugins: vec![
      plugin_manifest(
        ALPHA,
        NodeKind::Singleton,
        "fibrae_provider_v1_alpha",
        UpdateMode::Reload,
      ),
      plugin_manifest(
        BETA,
        NodeKind::Dictionary,
        "fibrae_provider_v1_beta",
        UpdateMode::Reload,
      ),
      plugin_manifest(
        GAMMA,
        NodeKind::Array,
        "fibrae_provider_v1_gamma",
        UpdateMode::Reload,
      ),
    ],
  };
  for plugin in &mut manifest.plugins {
    plugin.schema = schema.clone();
  }
  manifest
}

/// Write a signed local package directory containing the real fixture payload.
pub fn write_package(directory: &Path, manifest: &mut Manifest, key: &[u8]) {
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

/// Generate a signing key and build the matching package trust policy.
pub fn key_and_trust() -> (Vec<u8>, TrustPolicy) {
  let key = generate_signing_key().expect("key");
  let trust = TrustPolicy::signed(vec![
    trusted_key_from_pkcs8(&key, Some("integration".into())).expect("trusted key"),
  ]);
  (key, trust)
}

/// An artifact host that trusts local packages from the same user.
pub fn host() -> Arc<ArtifactHost> {
  Arc::new(ArtifactHost::new(HostTrustPolicy::local_same_user()))
}

/// Local package sources over the given directories.
pub fn sources(directories: Vec<PathBuf>) -> Sources {
  Sources {
    directories,
    registries: Vec::new(),
    fetcher: None,
  }
}

/// Write a file, creating parent directories.
pub fn write(path: &Path, text: &str) {
  if let Some(parent) = path.parent() {
    fs::create_dir_all(parent).expect("create parent");
  }
  fs::write(path, text).expect("write file");
}

// --- built-in provider ---------------------------------------------------

/// A built-in provider that records its lifecycle events.
pub struct RecordingProvider {
  /// Name recorded in events.
  pub name: String,
  /// Shared event log.
  pub events: Arc<Mutex<Vec<String>>>,
}

/// A loaded instance of the recording provider.
pub struct RecordingInstance {
  name: String,
  events: Arc<Mutex<Vec<String>>>,
}

impl Provider for RecordingProvider {
  fn load(
    &self,
    _config: GenericValue,
    _host: &ProviderHost,
  ) -> Result<Box<dyn ProviderInstance>, ProviderError> {
    self
      .events
      .lock()
      .expect("events")
      .push(format!("load:{}", self.name));
    Ok(Box::new(RecordingInstance {
      name: self.name.clone(),
      events: Arc::clone(&self.events),
    }))
  }
}

impl ProviderInstance for RecordingInstance {
  fn configure(&mut self, _config: GenericValue) -> Result<(), ProviderError> {
    self
      .events
      .lock()
      .expect("events")
      .push(format!("configure:{}", self.name));
    Ok(())
  }

  fn reload(&mut self, _config: GenericValue) -> Result<(), ProviderError> {
    self
      .events
      .lock()
      .expect("events")
      .push(format!("reload:{}", self.name));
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
    self
      .events
      .lock()
      .expect("events")
      .push(format!("release:{}", self.name));
    Ok(())
  }
}

/// A built-in artifact supplying one singleton plugin with the fixture schema.
pub fn builtin_artifact(plugin: &str, events: Arc<Mutex<Vec<String>>>) -> BuiltinArtifact {
  BuiltinArtifact {
    id: ArtifactId::new(BUILTIN_ARTIFACT).expect("artifact id"),
    version: "1.0.0".parse().expect("version"),
    plugins: vec![BuiltinPlugin {
      id: plugin_id(plugin),
      node_kind: NodeKind::Singleton,
      schema: fixture_schema(),
      dependencies: Vec::new(),
      conflicts: Vec::new(),
      update_mode: UpdateMode::InPlace,
      provider: Arc::new(RecordingProvider {
        name: plugin.to_owned(),
        events,
      }),
    }],
  }
}
