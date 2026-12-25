//! Distribution verification, store, and resolution tests.

#![expect(
  clippy::expect_used,
  reason = "tests and examples assert on fixture data"
)]

use std::fs;
use std::path::{Path, PathBuf};

use fibrae_abi::AbiDescriptor;
use fibrae_config::{AdditionalFields, Field, Schema};
use fibrae_distribution::{
  Dependency, DistributionError, LocalPackage, Manifest, Metadata, PackageSource, PackageStore,
  Payload, PolicyDecision, SignatureStatus, Sources, TrustPolicy, abi_compatible, digest_bytes,
  generate_signing_key, parse_manifest, resolve, sign_manifest, trusted_key_from_pkcs8,
  verify_local_package,
};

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
    config: Some(Schema::Mapping {
      fields: vec![
        Field::new(
          "token",
          Schema::String {
            min_len: None,
            max_len: None,
          },
        )
        .secret(),
      ],
      additional: AdditionalFields::Deny,
    }),
  }
}

fn write_package(
  directory: &Path,
  manifest: &mut Manifest,
  payload: &[u8],
  key: Option<&[u8]>,
) -> PathBuf {
  fs::create_dir_all(directory).expect("package dir");
  manifest.payload.digest = digest_bytes(payload);
  manifest.payload.size = payload.len() as u64;
  fs::write(directory.join("payload.so"), payload).expect("payload");
  let manifest_bytes = serde_json::to_vec_pretty(manifest).expect("manifest json");
  fs::write(directory.join("manifest.json"), &manifest_bytes).expect("manifest");
  if let Some(key) = key {
    fs::write(
      directory.join("manifest.sig"),
      sign_manifest(&manifest_bytes, key).expect("sign"),
    )
    .expect("sig");
  }
  directory.to_path_buf()
}

fn signed_package(directory: &Path, id: &str, version: &str) -> (Vec<u8>, LocalPackage) {
  let key = generate_signing_key().expect("key");
  let mut manifest = manifest(id, version);
  write_package(directory, &mut manifest, b"native-bytes", Some(&key));
  let package = fibrae_distribution::read_local_package(directory).expect("read package");
  (key, package)
}

fn trusted(key: &[u8]) -> TrustPolicy {
  TrustPolicy::signed(vec![
    trusted_key_from_pkcs8(key, Some("test".into())).expect("trusted key"),
  ])
}

#[test]
fn manifests_are_strict_and_validated() {
  let mut manifest = manifest("demo", "1.0.0");
  manifest.payload.digest = "0".repeat(64);
  let bytes = serde_json::to_vec(&manifest).expect("json");
  assert!(parse_manifest(&bytes).is_ok());
  let mut with_unknown: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
  with_unknown["unexpected"] = serde_json::json!(true);
  assert!(parse_manifest(&serde_json::to_vec(&with_unknown).expect("json")).is_err());
  assert!(parse_manifest(b"not json").is_err());
  manifest.schema_version = 2;
  assert!(parse_manifest(&serde_json::to_vec(&manifest).expect("json")).is_err());
  manifest.schema_version = 1;
  manifest.id = "../escape".into();
  assert!(parse_manifest(&serde_json::to_vec(&manifest).expect("json")).is_err());
  manifest.id = "demo".into();
  manifest.payload.file = "../payload.so".into();
  assert!(parse_manifest(&serde_json::to_vec(&manifest).expect("json")).is_err());
  manifest.payload.file = "payload.so".into();
  manifest.payload.digest = "ABC".into();
  assert!(parse_manifest(&serde_json::to_vec(&manifest).expect("json")).is_err());
}

#[test]
fn a_valid_signature_from_a_trusted_key_allows_the_package() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key, package) = signed_package(directory.path(), "demo", "1.0.0");
  let report = verify_local_package(&package, &trusted(&key)).expect("verify");
  assert!(report.allowed());
  assert_eq!(report.signature, SignatureStatus::Trusted);
  assert_eq!(report.signer.as_deref(), Some("test"));
  assert!(report.digest_ok && report.size_ok && report.abi_ok);
}

#[test]
fn a_tampered_manifest_invalidates_the_signature() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key, package) = signed_package(directory.path(), "demo", "1.0.0");
  fs::write(
    directory.path().join("manifest.json"),
    package
      .manifest_bytes
      .iter()
      .copied()
      .chain(b" ".iter().copied())
      .collect::<Vec<_>>(),
  )
  .expect("tamper");
  let package = fibrae_distribution::read_local_package(directory.path()).expect("read");
  let report = verify_local_package(&package, &trusted(&key)).expect("verify");
  assert!(!report.allowed());
  assert_eq!(report.signature, SignatureStatus::Invalid);
}

#[test]
fn an_untrusted_key_is_reported_as_untrusted() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (_key, package) = signed_package(directory.path(), "demo", "1.0.0");
  let other = generate_signing_key().expect("key");
  let report = verify_local_package(&package, &trusted(&other)).expect("verify");
  assert!(!report.allowed());
  assert_eq!(report.signature, SignatureStatus::Untrusted);
}

#[test]
fn unsigned_packages_need_explicit_policy() {
  let directory = tempfile::tempdir().expect("tempdir");
  let mut manifest = manifest("demo", "1.0.0");
  write_package(directory.path(), &mut manifest, b"bytes", None);
  let package = fibrae_distribution::read_local_package(directory.path()).expect("read");
  let denied = verify_local_package(&package, &TrustPolicy::signed(Vec::new())).expect("verify");
  assert!(!denied.allowed());
  assert_eq!(denied.signature, SignatureStatus::Unsigned);
  let allowed = verify_local_package(&package, &TrustPolicy::local_unsigned()).expect("verify");
  assert!(allowed.allowed());
}

#[test]
fn payload_digest_and_size_mismatches_are_rejected() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key, package) = signed_package(directory.path(), "demo", "1.0.0");
  fs::write(directory.path().join("payload.so"), b"changed").expect("tamper");
  let report = verify_local_package(&package, &trusted(&key)).expect("verify");
  assert!(!report.allowed());
  assert!(!report.digest_ok || !report.size_ok);
  assert_eq!(report.policy, PolicyDecision::Denied);
}

#[test]
fn the_store_verifies_before_writing_and_installs_immutably() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key, package) = signed_package(&directory.path().join("pkg"), "demo", "1.0.0");
  let report = verify_local_package(&package, &trusted(&key)).expect("verify");
  let store = PackageStore::open(directory.path().join("store")).expect("store");
  let installed = store
    .install(
      &package,
      &report,
      PackageSource::Directory {
        path: directory.path().join("pkg"),
      },
    )
    .expect("install");
  assert_eq!(installed.manifest.id, "demo");
  assert!(
    store
      .payload_path(
        &installed.manifest.id.parse().expect("id"),
        &installed.manifest.version
      )
      .exists()
  );
  assert_eq!(store.installed().expect("installed").len(), 1);
  let again = store
    .install(
      &package,
      &report,
      PackageSource::Directory {
        path: directory.path().join("pkg"),
      },
    )
    .expect("idempotent");
  assert_eq!(again, installed);
}

#[test]
fn an_unverified_package_is_never_installed() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key, package) = signed_package(&directory.path().join("pkg"), "demo", "1.0.0");
  let report = verify_local_package(&package, &trusted(&generate_signing_key().expect("other")))
    .expect("verify");
  assert!(!report.allowed());
  let store = PackageStore::open(directory.path().join("store")).expect("store");
  let error = store
    .install(
      &package,
      &report,
      PackageSource::Directory {
        path: directory.path().join("pkg"),
      },
    )
    .expect_err("denied");
  assert!(matches!(error, DistributionError::PolicyDenied(_)));
  assert!(store.installed().expect("installed").is_empty());
  let _ = key;
}

#[test]
fn a_conflicting_reinstall_is_rejected() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key, package) = signed_package(&directory.path().join("pkg"), "demo", "1.0.0");
  let report = verify_local_package(&package, &trusted(&key)).expect("verify");
  let store = PackageStore::open(directory.path().join("store")).expect("store");
  store
    .install(
      &package,
      &report,
      PackageSource::Directory {
        path: directory.path().join("pkg"),
      },
    )
    .expect("install");
  fs::write(
    directory.path().join("pkg").join("payload.so"),
    b"different bytes",
  )
  .expect("payload");
  let mut changed_manifest = package.manifest.clone();
  changed_manifest.payload.digest = digest_bytes(b"different bytes");
  changed_manifest.payload.size = b"different bytes".len() as u64;
  let changed_bytes = serde_json::to_vec_pretty(&changed_manifest).expect("json");
  fs::write(
    directory.path().join("pkg").join("manifest.json"),
    &changed_bytes,
  )
  .expect("manifest");
  fs::write(
    directory.path().join("pkg").join("manifest.sig"),
    sign_manifest(&changed_bytes, &key).expect("sign"),
  )
  .expect("sig");
  let changed =
    fibrae_distribution::read_local_package(&directory.path().join("pkg")).expect("read");
  let report = verify_local_package(&changed, &trusted(&key)).expect("verify");
  let error = store
    .install(
      &changed,
      &report,
      PackageSource::Directory {
        path: directory.path().join("pkg"),
      },
    )
    .expect_err("conflict");
  assert!(matches!(error, DistributionError::AlreadyInstalled(_)));
}

#[test]
fn removing_an_installed_package_works_and_missing_removal_errors() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key, package) = signed_package(&directory.path().join("pkg"), "demo", "1.0.0");
  let report = verify_local_package(&package, &trusted(&key)).expect("verify");
  let store = PackageStore::open(directory.path().join("store")).expect("store");
  store
    .install(
      &package,
      &report,
      PackageSource::Directory {
        path: directory.path().join("pkg"),
      },
    )
    .expect("install");
  let id = package.manifest.id.parse().expect("id");
  store
    .remove(&id, &package.manifest.version)
    .expect("remove");
  assert!(store.installed().expect("installed").is_empty());
  assert!(matches!(
    store.remove(&id, &package.manifest.version),
    Err(DistributionError::NotInstalled(_))
  ));
}

#[test]
fn interrupted_staging_directories_are_cleaned_on_open() {
  let directory = tempfile::tempdir().expect("tempdir");
  let store_root = directory.path().join("store");
  fs::create_dir_all(store_root.join("tmp").join("partial-install")).expect("tmp");
  fs::write(
    store_root
      .join("tmp")
      .join("partial-install")
      .join("payload"),
    b"junk",
  )
  .expect("junk");
  PackageStore::open(&store_root).expect("store");
  assert!(!store_root.join("tmp").join("partial-install").exists());
}

#[test]
fn local_sources_scan_directories_and_registries() {
  let directory = tempfile::tempdir().expect("tempdir");
  let first = directory.path().join("first");
  let second = directory.path().join("registry").join("second");
  let (key, _) = signed_package(&first, "alpha", "1.0.0");
  signed_package(&second, "beta", "1.0.0");
  let sources = Sources {
    directories: vec![first],
    registries: vec![directory.path().join("registry")],
    fetcher: None,
  };
  let candidates = sources.scan().expect("scan");
  assert_eq!(candidates.len(), 2);
  assert!(
    candidates
      .iter()
      .any(|candidate| candidate.manifest.id == "alpha")
  );
  assert!(
    candidates
      .iter()
      .any(|candidate| candidate.manifest.id == "beta")
  );
  assert!(
    candidates
      .iter()
      .all(|candidate| candidate.report.is_none())
  );
  let _ = key;
}

#[test]
fn dependency_resolution_orders_dependencies_first() {
  let mut plugin = manifest("plugin", "1.0.0");
  plugin.dependencies = vec![Dependency {
    id: "base".into(),
    requirement: "^1".into(),
  }];
  let mut base = manifest("base", "1.2.0");
  base.dependencies = Vec::new();
  let ordered = resolve(
    &[Dependency {
      id: "plugin".into(),
      requirement: "^1".into(),
    }],
    &[plugin, base],
  )
  .expect("resolve");
  assert_eq!(
    ordered
      .iter()
      .map(|manifest| manifest.id.as_str())
      .collect::<Vec<_>>(),
    ["base", "plugin"]
  );
}

#[test]
fn dependency_errors_are_typed() {
  let mut plugin = manifest("plugin", "1.0.0");
  plugin.dependencies = vec![Dependency {
    id: "missing".into(),
    requirement: "^1".into(),
  }];
  let error = resolve(
    &[Dependency {
      id: "plugin".into(),
      requirement: "^1".into(),
    }],
    &[plugin],
  )
  .expect_err("missing");
  assert_eq!(error.code(), "dependency_missing");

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
  let error = resolve(
    &[Dependency {
      id: "a".into(),
      requirement: "^1".into(),
    }],
    &[a, b],
  )
  .expect_err("cycle");
  assert_eq!(error.code(), "dependency_cycle");
}

#[test]
fn abi_compatibility_uses_the_generic_descriptor() {
  let manifest = manifest("demo", "1.0.0");
  assert!(abi_compatible(&manifest));
  let mut bad = manifest;
  bad.abi.target = "not-a-real-target".into();
  assert!(!abi_compatible(&bad));
}

#[test]
fn a_trusted_signing_key_is_derived_from_pkcs8() {
  let key = generate_signing_key().expect("key");
  let trusted = trusted_key_from_pkcs8(&key, Some("label".into())).expect("trusted");
  assert!(trusted.label.as_deref() == Some("label"));
  assert!(!trusted.public_key.is_empty());
}

#[test]
fn package_source_serialization_is_machine_readable() {
  let source = PackageSource::Directory {
    path: PathBuf::from("/tmp/pkg"),
  };
  let json = serde_json::to_string(&source).expect("json");
  assert!(json.contains("directory"));
  let decoded: PackageSource = serde_json::from_str(&json).expect("decode");
  assert_eq!(decoded, source);
}
