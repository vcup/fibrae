//! Artifact code lifecycle test in its own process, so the fixture event log
//! environment variable is isolated from the other behavior tests.

#![expect(clippy::expect_used, reason = "test assertions use expect")]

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
  PluginStatus,
};

fn fixture_path() -> PathBuf {
  let mut target_dir = std::env::current_exe().expect("current exe");
  assert!(target_dir.pop(), "deps dir");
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
      panic!("artifact fixture not built; run `cargo build -p fibrae-artifacts-test-fixture`")
    })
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

fn behavior_schema() -> PluginSchema {
  PluginSchema::new(
    vec![string_field("label", "default")],
    AdditionalFields::Allow,
  )
}

fn plugin_manifest(id: &str, node_kind: NodeKind, provider_entry: &str) -> PluginManifest {
  PluginManifest {
    id: PluginId::parse(id).expect("valid plugin ID"),
    node_kind,
    provider_entry: provider_entry.into(),
    schema: behavior_schema(),
    dependencies: Vec::new(),
    conflicts: Vec::new(),
    update_mode: UpdateMode::Reload,
  }
}

fn manifest(plugins: Vec<PluginManifest>) -> Manifest {
  Manifest {
    schema_version: SCHEMA_VERSION,
    id: "demo".into(),
    version: "1.0.0".parse().expect("version"),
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
    plugins,
  }
}

fn write_package(directory: &Path, manifest: &mut Manifest) -> Vec<u8> {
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
  key
}

fn registration(directory: &Path, key: &[u8]) -> DynamicArtifactRegistration {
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

fn events(path: &Path) -> Vec<String> {
  std::fs::read_to_string(path)
    .unwrap_or_default()
    .lines()
    .map(str::to_owned)
    .collect()
}

fn configs(entries: Vec<(&str, GenericValue)>) -> EffectiveConfigurations {
  entries
    .into_iter()
    .map(|(id, value)| {
      (
        PluginId::parse(id).expect("plugin ID"),
        PluginConfigInput::Value(value),
      )
    })
    .collect()
}

#[test]
fn artifact_init_runs_once_and_deinit_after_the_last_code_handle() {
  let log = std::env::temp_dir().join(format!(
    "fibrae-loader-lifecycle-{}.log",
    std::process::id()
  ));
  let _ = fs::remove_file(&log);
  // SAFETY: this test binary contains one test, so no other test reads or
  // writes the process environment concurrently.
  unsafe { std::env::set_var("FIBRAE_ARTIFACT_EVENT_LOG", &log) };
  let dir = tempfile::tempdir().expect("tempdir");
  let mut manifest = manifest(vec![
    plugin_manifest(
      "demo.alpha",
      NodeKind::Singleton,
      "fibrae_provider_v1_alpha",
    ),
    plugin_manifest("demo.beta", NodeKind::Dictionary, "fibrae_provider_v1_beta"),
  ]);
  let key = write_package(dir.path(), &mut manifest);
  let host = Arc::new(ArtifactHost::new(HostTrustPolicy::local_same_user()));
  let mut loader = Loader::new(LoaderConfig {
    host: Arc::clone(&host),
    kernel: None,
    builtins: Vec::new(),
  });
  loader.register_dynamic_artifact(registration(dir.path(), &key));
  let report = loader.reconcile(&configs(vec![
    (
      "demo.alpha",
      GenericValue::Mapping(vec![(
        "label".to_owned(),
        GenericValue::String("one".into()),
      )]),
    ),
    (
      "demo.beta",
      GenericValue::Mapping(vec![(
        "left".to_owned(),
        GenericValue::Mapping(vec![(
          "label".to_owned(),
          GenericValue::String("left".into()),
        )]),
      )]),
    ),
  ]));
  assert_eq!(report.outcomes.len(), 2);
  for outcome in &report.outcomes {
    assert_eq!(outcome.status, PluginStatus::Loaded);
  }
  // One artifact load initializes the code once for both providers.
  assert_eq!(
    events(&log),
    vec![
      "init".to_owned(),
      "load:alpha".to_owned(),
      "load:beta".to_owned()
    ]
  );
  // Disabling one provider leaves the other holding the code.
  loader.set_enabled(&PluginId::parse("demo.alpha").expect("id"), false);
  loader.reconcile(&configs(vec![(
    "demo.beta",
    GenericValue::Mapping(vec![(
      "left".to_owned(),
      GenericValue::Mapping(vec![(
        "label".to_owned(),
        GenericValue::String("left".into()),
      )]),
    )]),
  )]));
  assert_eq!(
    events(&log),
    vec![
      "init".to_owned(),
      "load:alpha".to_owned(),
      "load:beta".to_owned(),
      "release:alpha".to_owned()
    ]
  );
  // Disabling the last holder releases the code handle and runs deinit.
  loader.set_enabled(&PluginId::parse("demo.beta").expect("id"), false);
  loader.reconcile(&EffectiveConfigurations::new());
  assert_eq!(
    events(&log),
    vec![
      "init".to_owned(),
      "load:alpha".to_owned(),
      "load:beta".to_owned(),
      "release:alpha".to_owned(),
      "release:beta".to_owned(),
      "deinit".to_owned()
    ]
  );
  assert_eq!(host.handles(&ArtifactId::new("demo").expect("id")), 0);
  // SAFETY: see above.
  unsafe { std::env::remove_var("FIBRAE_ARTIFACT_EVENT_LOG") };
}
