//! Proves that failed verification, dependency, or ABI checks never load the
//! native fixture. The fixture appends `init` to an event log on every load;
//! this binary sets that variable once and runs all checks in one test so
//! environment mutation is confined to a single test in a single process.

#![expect(clippy::expect_used, reason = "test assertions use expect")]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fibrae_abi::AbiDescriptor;
use fibrae_artifacts::{ArtifactHost, TrustPolicy as HostTrustPolicy};
use fibrae_distribution::{
  Dependency, Manifest, Metadata, Payload, Sources, TrustPolicy, digest_bytes,
  generate_signing_key, sign_manifest, trusted_key_from_pkcs8,
};
use fibrae_manager::{Manager, ManagerConfig, ManagerError, PluginLifecycle, Request};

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

struct HostLifecycle {
  host: Arc<ArtifactHost>,
}

impl PluginLifecycle for HostLifecycle {
  fn activate(
    &self,
    request: fibrae_manager::ActivationRequest,
  ) -> Result<Box<dyn fibrae_manager::ActivePlugin>, ManagerError> {
    let lease = self
      .host
      .acquire(&request.id)
      .map_err(|error| ManagerError::Artifact(error.to_string()))?;
    Ok(Box::new(LeasePlugin { lease }))
  }
}

struct LeasePlugin {
  lease: fibrae_artifacts::ArtifactLease,
}

impl fibrae_manager::ActivePlugin for LeasePlugin {
  fn deactivate(self: Box<Self>) -> Result<(), ManagerError> {
    self.lease.release();
    Ok(())
  }
}

fn open(root: &Path, host: &Arc<ArtifactHost>, trust: TrustPolicy, sources: Sources) -> Manager {
  Manager::open(ManagerConfig {
    root: root.to_path_buf(),
    host: Arc::clone(host),
    trust,
    sources,
    lifecycle: Arc::new(HostLifecycle {
      host: Arc::clone(host),
    }),
    config: None,
    events: None,
  })
  .expect("manager")
}

fn events(path: &Path) -> Vec<String> {
  fs::read_to_string(path)
    .unwrap_or_default()
    .lines()
    .map(str::to_owned)
    .collect()
}

#[test]
fn failed_verification_never_initializes_native_code() {
  let directory = tempfile::tempdir().expect("tempdir");
  let log = directory.path().join("events.log");
  // SAFETY: this binary contains one test, so no other test thread observes
  // the environment. The variable is removed before returning.
  unsafe { std::env::set_var("FIBRAE_ARTIFACT_EVENT_LOG", &log) };
  let key = generate_signing_key().expect("key");
  let trusted = trusted_key_from_pkcs8(&key, Some("test".into())).expect("trusted");
  let host = Arc::new(ArtifactHost::new(HostTrustPolicy::default()));

  // Untrusted signer.
  let untrusted_dir = directory.path().join("untrusted");
  let mut untrusted = manifest("untrusted", "1.0.0");
  write_package(&untrusted_dir, &mut untrusted, &key);
  let other = generate_signing_key().expect("other key");
  let manager = open(
    &directory.path().join("state-untrusted"),
    &host,
    TrustPolicy::signed(vec![trusted_key_from_pkcs8(&other, None).expect("other")]),
    Sources {
      directories: vec![untrusted_dir],
      registries: Vec::new(),
      fetcher: None,
    },
  );
  let plan = manager
    .plan(Request::Install {
      id: "untrusted".into(),
      version: None,
    })
    .expect("plan");
  let error = manager
    .execute(&plan, Some(&fibrae_manager::Approval::grant(&plan)))
    .expect_err("untrusted");
  assert_eq!(error.code(), "policy_denied");
  assert!(host.artifact_ids().is_empty());

  // Malformed signature: verification fails before any digest or load work.
  let bad_sig_dir = directory.path().join("bad-signature");
  let mut bad_sig = manifest("bad-signature", "1.0.0");
  write_package(&bad_sig_dir, &mut bad_sig, &key);
  fs::write(bad_sig_dir.join("manifest.sig"), b"not a signature").expect("corrupt signature");
  let manager = open(
    &directory.path().join("state-bad-signature"),
    &host,
    TrustPolicy::signed(vec![trusted.clone()]),
    Sources {
      directories: vec![bad_sig_dir],
      registries: Vec::new(),
      fetcher: None,
    },
  );
  let plan = manager
    .plan(Request::Install {
      id: "bad-signature".into(),
      version: None,
    })
    .expect("plan");
  let error = manager
    .execute(&plan, Some(&fibrae_manager::Approval::grant(&plan)))
    .expect_err("bad signature");
  assert_eq!(error.code(), "policy_denied");

  // Tampered payload: the digest no longer matches the signed manifest.
  let tampered_dir = directory.path().join("tampered");
  let mut tampered = manifest("tampered", "1.0.0");
  write_package(&tampered_dir, &mut tampered, &key);
  fs::write(tampered_dir.join("payload.so"), b"tampered").expect("tamper");
  let manager = open(
    &directory.path().join("state-tampered"),
    &host,
    TrustPolicy::signed(vec![trusted.clone()]),
    Sources {
      directories: vec![tampered_dir],
      registries: Vec::new(),
      fetcher: None,
    },
  );
  let plan = manager
    .plan(Request::Install {
      id: "tampered".into(),
      version: None,
    })
    .expect("plan");
  let error = manager
    .execute(&plan, Some(&fibrae_manager::Approval::grant(&plan)))
    .expect_err("tampered");
  assert_eq!(error.code(), "policy_denied");

  // Missing dependency.
  let missing_dir = directory.path().join("missing");
  let mut missing = manifest("missing", "1.0.0");
  missing.dependencies = vec![Dependency {
    id: "absent".into(),
    requirement: "^1".into(),
  }];
  write_package(&missing_dir, &mut missing, &key);
  let manager = open(
    &directory.path().join("state-missing"),
    &host,
    TrustPolicy::signed(vec![trusted.clone()]),
    Sources {
      directories: vec![missing_dir],
      registries: Vec::new(),
      fetcher: None,
    },
  );
  let error = manager
    .plan(Request::Install {
      id: "missing".into(),
      version: None,
    })
    .expect_err("missing dependency");
  assert_eq!(error.code(), "dependency_missing");

  // ABI mismatch.
  let abi_dir = directory.path().join("abi");
  let mut wrong_abi = manifest("wrong-abi", "1.0.0");
  wrong_abi.abi.version = AbiDescriptor::CURRENT + 1;
  write_package(&abi_dir, &mut wrong_abi, &key);
  let manager = open(
    &directory.path().join("state-abi"),
    &host,
    TrustPolicy::signed(vec![trusted]),
    Sources {
      directories: vec![abi_dir],
      registries: Vec::new(),
      fetcher: None,
    },
  );
  let error = manager
    .plan(Request::Install {
      id: "wrong-abi".into(),
      version: None,
    })
    .expect_err("abi mismatch");
  assert_eq!(error.code(), "abi_mismatch");

  assert!(host.artifact_ids().is_empty());
  assert!(events(&log).is_empty(), "{:?}", events(&log));
  // SAFETY: single test in this binary.
  unsafe { std::env::remove_var("FIBRAE_ARTIFACT_EVENT_LOG") };
}
