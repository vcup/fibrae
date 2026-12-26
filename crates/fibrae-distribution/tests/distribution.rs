//! Distribution verification, store, and resolution tests.

#![expect(
  clippy::expect_used,
  reason = "tests and examples assert on fixture data"
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};

use fibrae_abi::AbiDescriptor;
use fibrae_config::{AdditionalFields, Field, Schema};
use fibrae_distribution::resolve_preferring;
use fibrae_distribution::{
  Dependency, DistributionError, LocalPackage, Manifest, Metadata, PackageSource, PackageStore,
  Payload, PolicyDecision, SignatureStatus, Sources, TrustPolicy, abi_compatible, digest_bytes,
  generate_signing_key, parse_manifest, read_local_package, resolve, sign_manifest,
  trusted_key_from_pkcs8, verify_local_package,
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
fn preferred_manifests_win_over_higher_source_candidates() {
  // An installed selection stays stable even when a source offers a newer
  // version that still satisfies the requirement.
  let mut plugin = manifest("plugin", "1.0.0");
  plugin.dependencies = vec![Dependency {
    id: "base".into(),
    requirement: "^1".into(),
  }];
  let mut base_source = manifest("base", "1.4.0");
  base_source.dependencies = Vec::new();
  let mut base_installed = manifest("base", "1.2.0");
  base_installed.dependencies = Vec::new();
  let ordered = resolve_preferring(
    &[Dependency {
      id: "plugin".into(),
      requirement: "^1".into(),
    }],
    &[plugin.clone(), base_source.clone()],
    &[base_installed.clone()],
  )
  .expect("resolve");
  assert_eq!(
    ordered
      .iter()
      .map(|manifest| (manifest.id.as_str(), manifest.version.to_string()))
      .collect::<Vec<_>>(),
    [("base", "1.2.0".to_owned()), ("plugin", "1.0.0".to_owned())]
  );
  // Without a preference the highest satisfying candidate is chosen.
  let ordered = resolve(
    &[Dependency {
      id: "plugin".into(),
      requirement: "^1".into(),
    }],
    &[plugin, base_source],
  )
  .expect("resolve");
  assert_eq!(ordered[0].version.to_string(), "1.4.0");
  let _ = base_installed;
}

#[test]
fn preferred_manifests_need_not_appear_in_candidates() {
  let mut plugin = manifest("plugin", "1.0.0");
  plugin.dependencies = vec![Dependency {
    id: "base".into(),
    requirement: "^1".into(),
  }];
  let mut base = manifest("base", "1.0.0");
  base.dependencies = Vec::new();
  let ordered = resolve_preferring(
    &[Dependency {
      id: "plugin".into(),
      requirement: "^1".into(),
    }],
    &[plugin],
    &[base],
  )
  .expect("resolve");
  assert_eq!(ordered.len(), 2);
  assert_eq!(ordered[0].id, "base");
}

#[test]
fn preferred_order_is_significant_and_duplicates_still_report_ambiguity() {
  let mut first = manifest("base", "1.0.0");
  first.dependencies = Vec::new();
  let mut second = first.clone();
  second.capabilities = vec!["other".into()];
  // Identical manifests collapse; differing manifests for the same version
  // remain ambiguous even when one of them is preferred.
  let roots = [Dependency {
    id: "base".into(),
    requirement: "^1".into(),
  }];
  let identical = resolve_preferring(&roots, &[first.clone(), first.clone()], &[first.clone()])
    .expect("identical duplicates collapse");
  assert_eq!(identical.len(), 1);
  let error = resolve_preferring(&roots, &[first.clone(), second.clone()], &[first])
    .expect_err("differing duplicates");
  assert_eq!(error.code(), "ambiguous_candidate");
  // First preferred manifest wins among several satisfying installed copies.
  let mut older = manifest("base", "1.0.0");
  older.dependencies = Vec::new();
  let mut newer = manifest("base", "1.1.0");
  newer.dependencies = Vec::new();
  let chosen = resolve_preferring(&roots, &[], &[older.clone(), newer.clone()]).expect("preferred");
  assert_eq!(chosen[0].version.to_string(), "1.0.0");
  let chosen = resolve_preferring(&roots, &[], &[newer, older]).expect("preferred");
  assert_eq!(chosen[0].version.to_string(), "1.1.0");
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

#[test]
fn resolution_enforces_conflicts_and_self_conflicts() {
  let mut plugin = manifest("plugin", "1.0.0");
  plugin.conflicts = vec!["base".into()];
  let base = manifest("base", "1.0.0");
  let error = resolve(
    &[
      Dependency {
        id: "plugin".into(),
        requirement: "^1".into(),
      },
      Dependency {
        id: "base".into(),
        requirement: "^1".into(),
      },
    ],
    &[plugin.clone(), base.clone()],
  )
  .expect_err("conflict between roots");
  assert_eq!(
    error,
    fibrae_distribution::ResolutionError::Conflict {
      left: "plugin".into(),
      right: "base".into(),
    }
  );
  assert_eq!(error.code(), "dependency_conflict");

  // A conflict declared by an already selected manifest is symmetric.
  let mut base_conflicting = base.clone();
  base_conflicting.conflicts = vec!["plugin".into()];
  let error = resolve(
    &[
      Dependency {
        id: "base".into(),
        requirement: "^1".into(),
      },
      Dependency {
        id: "plugin".into(),
        requirement: "^1".into(),
      },
    ],
    &[manifest("plugin", "1.0.0"), base_conflicting],
  )
  .expect_err("reverse conflict");
  assert_eq!(error.code(), "dependency_conflict");

  let mut self_conflict = manifest("selfish", "1.0.0");
  self_conflict.conflicts = vec!["selfish".into()];
  let error = resolve(
    &[Dependency {
      id: "selfish".into(),
      requirement: "^1".into(),
    }],
    &[self_conflict],
  )
  .expect_err("self conflict");
  assert_eq!(
    error,
    fibrae_distribution::ResolutionError::Conflict {
      left: "selfish".into(),
      right: "selfish".into(),
    }
  );

  // Declaring a conflict with an artifact that is not selected is fine.
  let mut unselected = manifest("lonely", "1.0.0");
  unselected.conflicts = vec!["absent".into()];
  let expected = unselected.clone();
  assert_eq!(
    resolve(
      &[Dependency {
        id: "lonely".into(),
        requirement: "^1".into(),
      }],
      &[unselected],
    )
    .expect("unselected conflict is harmless"),
    vec![expected]
  );
}

#[test]
fn dependency_cycles_are_reported() {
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
  assert!(matches!(
    error,
    fibrae_distribution::ResolutionError::Cycle { .. }
  ));
  assert_eq!(error.code(), "dependency_cycle");
}

#[test]
fn prerelease_requirements_follow_semver() {
  let stable = manifest("demo", "1.0.0");
  let prerelease = manifest("demo", "1.0.0-alpha.1");
  let candidates = [stable.clone(), prerelease.clone()];
  // A prerelease only matches a requirement that names a prerelease with the
  // same major/minor/patch.
  let error = resolve(
    &[Dependency {
      id: "demo".into(),
      requirement: "^1.0.0".into(),
    }],
    std::slice::from_ref(&prerelease),
  )
  .expect_err("stable requirement excludes prereleases");
  assert_eq!(error.code(), "dependency_missing");
  let chosen = resolve(
    &[Dependency {
      id: "demo".into(),
      requirement: "^1.0.0".into(),
    }],
    &candidates,
  )
  .expect("stable chosen");
  assert_eq!(chosen[0].version.to_string(), "1.0.0");
  // `^1.0.0-alpha` admits prereleases at 1.0.0 and also the stable 1.0.0
  // release, per semver caret semantics. Use an explicit upper bound to pin
  // the prerelease range.
  let chosen = resolve(
    &[Dependency {
      id: "demo".into(),
      requirement: "^1.0.0-alpha".into(),
    }],
    std::slice::from_ref(&prerelease),
  )
  .expect("prerelease matches");
  assert_eq!(chosen[0].version.to_string(), "1.0.0-alpha.1");
  // With both available, the caret prerelease requirement still prefers the
  // stable release because semver treats `^1.0.0-alpha` as a range that includes
  // 1.0.0. (The task example expected 1.0.0 to be excluded; standard semver
  // semantics do not do that.)
  let chosen = resolve(
    &[Dependency {
      id: "demo".into(),
      requirement: "^1.0.0-alpha".into(),
    }],
    &candidates,
  )
  .expect("caret prerelease includes stable");
  assert_eq!(chosen[0].version.to_string(), "1.0.0");
  let chosen = resolve(
    &[Dependency {
      id: "demo".into(),
      requirement: ">=1.0.0-alpha, <1.0.0".into(),
    }],
    &[stable, prerelease],
  )
  .expect("bounded prerelease range");
  assert_eq!(chosen[0].version.to_string(), "1.0.0-alpha.1");
}

#[test]
fn scanning_ignores_directories_without_a_manifest() {
  let directory = tempfile::tempdir().expect("tempdir");
  let first = directory.path().join("first");
  signed_package(&first, "alpha", "1.0.0");
  fs::create_dir_all(directory.path().join("empty")).expect("empty dir");
  fs::create_dir_all(directory.path().join("registry").join("not-a-package")).expect("registry");
  let sources = Sources {
    directories: vec![first, directory.path().join("empty")],
    registries: vec![directory.path().join("registry")],
    fetcher: None,
  };
  let candidates = sources.scan().expect("scan");
  assert_eq!(candidates.len(), 1);
  assert_eq!(candidates[0].manifest.id, "alpha");
}

struct FakeFetcher {
  source: PathBuf,
  locator: String,
  calls: std::sync::atomic::AtomicUsize,
}

impl fibrae_distribution::SourceFetcher for FakeFetcher {
  fn fetch(&self, locator: &str, destination: &Path) -> Result<PathBuf, DistributionError> {
    self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    if locator != self.locator {
      return Err(DistributionError::UnsupportedSource(locator.into()));
    }
    fs::create_dir_all(destination).expect("destination");
    for file in ["manifest.json", "manifest.sig", "payload.so"] {
      fs::copy(self.source.join(file), destination.join(file)).expect("copy");
    }
    Ok(destination.to_path_buf())
  }
}

fn fetcher_sources(source: &Path, locator: &str) -> Sources {
  Sources {
    directories: Vec::new(),
    registries: Vec::new(),
    fetcher: Some(Box::new(FakeFetcher {
      source: source.to_path_buf(),
      locator: locator.into(),
      calls: std::sync::atomic::AtomicUsize::new(0),
    })),
  }
}

#[test]
fn remote_fetch_requires_a_configured_fetcher() {
  let sources = Sources::new();
  let error = sources
    .fetch("https://example.invalid/demo")
    .expect_err("no fetcher");
  assert!(matches!(error, DistributionError::UnsupportedSource(_)));
  assert_eq!(error.code(), "unsupported_source");
  assert!(
    error
      .to_string()
      .contains("no source fetcher is configured")
  );
}

#[test]
fn a_fake_fetcher_produces_unverified_remote_candidates() {
  let directory = tempfile::tempdir().expect("tempdir");
  let source = directory.path().join("source");
  let (key, _) = signed_package(&source, "demo", "1.0.0");
  let sources = fetcher_sources(&source, "fake://demo");
  let candidate = sources.fetch("fake://demo").expect("fetch");
  assert_eq!(
    candidate.source,
    PackageSource::Remote {
      locator: "fake://demo".into()
    }
  );
  assert_eq!(candidate.manifest.id, "demo");
  assert!(candidate.report.is_none());
  let package_dir = candidate.directory.clone().expect("directory");
  assert!(package_dir.join("manifest.json").exists());
  assert!(package_dir.join("payload.so").exists());
  let package = read_local_package(&package_dir).expect("read fetched");
  let report = verify_local_package(&package, &trusted(&key)).expect("verify fetched");
  assert!(report.allowed());
  fs::remove_dir_all(&package_dir).expect("cleanup");

  let remote = sources
    .scan_remote(&["fake://demo".into()])
    .expect("scan remote");
  assert_eq!(remote.len(), 1);
  assert_eq!(remote[0].manifest.id, "demo");
  assert!(remote[0].report.is_none());
  fs::remove_dir_all(remote[0].directory.as_ref().expect("remote dir")).expect("cleanup");

  let verified = sources
    .fetch_verified("fake://demo", &trusted(&key))
    .expect("fetch verified");
  assert_eq!(
    verified.report.as_ref().expect("report").signature,
    SignatureStatus::Trusted
  );
  fs::remove_dir_all(verified.directory.as_ref().expect("verified dir")).expect("cleanup");

  let error = sources.fetch("fake://other").expect_err("unknown locator");
  assert!(matches!(error, DistributionError::UnsupportedSource(_)));
}

#[cfg(unix)]
#[test]
fn symlinked_package_files_are_policy_denials() {
  use std::os::unix::fs::symlink;

  let directory = tempfile::tempdir().expect("tempdir");
  let (key, package) = signed_package(&directory.path().join("pkg"), "demo", "1.0.0");
  let report = verify_local_package(&package, &trusted(&key)).expect("verify");
  assert!(report.allowed());

  let payload = directory.path().join("pkg").join("payload.so");
  let outside = directory.path().join("outside.so");
  fs::copy(&payload, &outside).expect("copy");
  fs::remove_file(&payload).expect("remove payload");
  symlink(&outside, &payload).expect("symlink payload");
  let error = verify_local_package(&package, &trusted(&key)).expect_err("symlinked payload");
  assert!(matches!(error, DistributionError::PolicyDenied(_)));
  assert_eq!(error.code(), "policy_denied");
  assert!(error.to_string().contains("symbolic link"));

  let manifest_dir = directory.path().join("linked-manifest");
  signed_package(&manifest_dir, "demo", "1.0.0");
  fs::rename(
    manifest_dir.join("manifest.json"),
    manifest_dir.join("real-manifest.json"),
  )
  .expect("rename manifest");
  symlink(
    manifest_dir.join("real-manifest.json"),
    manifest_dir.join("manifest.json"),
  )
  .expect("symlink manifest");
  let error = read_local_package(&manifest_dir).expect_err("symlinked manifest");
  assert!(matches!(error, DistributionError::PolicyDenied(_)));

  let signature_dir = directory.path().join("linked-signature");
  signed_package(&signature_dir, "demo", "1.0.0");
  fs::rename(
    signature_dir.join("manifest.sig"),
    signature_dir.join("real-manifest.sig"),
  )
  .expect("rename signature");
  symlink(
    signature_dir.join("real-manifest.sig"),
    signature_dir.join("manifest.sig"),
  )
  .expect("symlink signature");
  let error = read_local_package(&signature_dir).expect_err("symlinked signature");
  assert!(matches!(error, DistributionError::PolicyDenied(_)));

  // A payload swapped for a symlink after verification is refused at install.
  let install_dir = directory.path().join("install-pkg");
  let (key, package) = signed_package(&install_dir, "demo", "1.0.0");
  let report = verify_local_package(&package, &trusted(&key)).expect("verify");
  let payload = install_dir.join("payload.so");
  fs::remove_file(&payload).expect("remove payload");
  symlink(&outside, &payload).expect("symlink payload");
  let store = PackageStore::open(directory.path().join("store")).expect("store");
  let error = store
    .install(
      &package,
      &report,
      PackageSource::Directory {
        path: install_dir.clone(),
      },
    )
    .expect_err("install refuses symlinked payload");
  assert!(matches!(error, DistributionError::PolicyDenied(_)));
  assert!(store.installed().expect("installed").is_empty());
}

#[test]
fn non_file_payloads_and_unsafe_names_are_rejected() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key, package) = signed_package(&directory.path().join("pkg"), "demo", "1.0.0");
  let payload = directory.path().join("pkg").join("payload.so");
  fs::remove_file(&payload).expect("remove payload");
  fs::create_dir(&payload).expect("payload directory");
  let error = verify_local_package(&package, &trusted(&key)).expect_err("directory payload");
  assert!(matches!(error, DistributionError::PolicyDenied(_)));
  assert!(error.to_string().contains("not a regular file"));

  // A manually constructed package with a traversal payload path is rejected
  // by verification even if it bypassed manifest parsing.
  let mut unsafe_package = package.clone();
  unsafe_package.manifest.payload.file = "../outside.so".into();
  let error = verify_local_package(&unsafe_package, &trusted(&key)).expect_err("unsafe path");
  assert!(matches!(error, DistributionError::PolicyDenied(_)));
  assert!(error.to_string().contains("safe path component"));

  assert!(!fibrae_distribution::is_safe_component(""));
  assert!(!fibrae_distribution::is_safe_component("."));
  assert!(!fibrae_distribution::is_safe_component(".."));
  assert!(!fibrae_distribution::is_safe_component("../payload.so"));
  assert!(!fibrae_distribution::is_safe_component("dir/payload.so"));
  assert!(!fibrae_distribution::is_safe_component("dir\\payload.so"));
  assert!(!fibrae_distribution::is_safe_component("bad\nname"));
  assert!(fibrae_distribution::is_safe_component("payload.so"));
}

#[test]
fn local_unsigned_still_rejects_invalid_signatures_with_reasons() {
  let directory = tempfile::tempdir().expect("tempdir");
  signed_package(&directory.path().join("pkg"), "demo", "1.0.0");
  fs::write(
    directory.path().join("pkg").join("manifest.sig"),
    b"not a signature",
  )
  .expect("corrupt signature");
  let package = read_local_package(&directory.path().join("pkg")).expect("read");
  let report = verify_local_package(&package, &TrustPolicy::local_unsigned()).expect("verify");
  assert!(!report.allowed());
  assert_eq!(report.signature, SignatureStatus::Invalid);
  assert_eq!(report.policy, PolicyDecision::Denied);
  assert!(
    report
      .reasons
      .iter()
      .any(|reason| reason.contains("malformed"))
  );

  // A valid signature from an untrusted key is also denied under local_unsigned.
  signed_package(&directory.path().join("other"), "other", "1.0.0");
  let other_package = read_local_package(&directory.path().join("other")).expect("read other");
  let report =
    verify_local_package(&other_package, &TrustPolicy::local_unsigned()).expect("verify");
  assert!(!report.allowed());
  assert_eq!(report.signature, SignatureStatus::Untrusted);
  assert!(
    report
      .reasons
      .iter()
      .any(|reason| reason.contains("not trusted"))
  );

  // The signed policy denial includes the unsigned reason text.
  let mut unsigned = manifest("unsigned", "1.0.0");
  write_package(
    &directory.path().join("unsigned"),
    &mut unsigned,
    b"bytes",
    None,
  );
  let package = read_local_package(&directory.path().join("unsigned")).expect("read");
  let report = verify_local_package(&package, &TrustPolicy::signed(Vec::new())).expect("verify");
  assert!(!report.allowed());
  assert!(
    report
      .reasons
      .iter()
      .any(|reason| reason.contains("unsigned"))
  );
  assert!(
    report
      .reasons
      .iter()
      .any(|reason| reason.contains("requires a signature"))
  );
}

#[test]
fn manifest_config_schema_round_trips() {
  let mut package = manifest("demo", "1.0.0");
  package.config = Some(Schema::Mapping {
    fields: vec![
      Field::new(
        "token",
        Schema::String {
          min_len: Some(8),
          max_len: Some(64),
        },
      )
      .secret()
      .required(),
    ],
    additional: AdditionalFields::Deny,
  });
  let bytes = serde_json::to_vec(&package).expect("json");
  let decoded: Manifest = serde_json::from_slice(&bytes).expect("decode");
  assert_eq!(decoded, package);
  let schema = decoded.config.expect("config schema");
  let Schema::Mapping { fields, additional } = schema else {
    panic!("expected mapping schema");
  };
  assert_eq!(additional, AdditionalFields::Deny);
  assert_eq!(fields.len(), 1);
  assert_eq!(fields[0].name, "token");
  assert!(fields[0].secret);
  assert!(fields[0].required);

  // `fibrae_config::Schema` does not deny unknown fields: unknown keys inside
  // `config` are ignored while the manifest object itself stays strict.
  let mut value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
  value["config"]["unknown_schema_key"] = serde_json::json!(true);
  let lenient: Manifest = serde_json::from_value(value).expect("unknown schema keys ignored");
  assert_eq!(lenient.config, package.config);
  let mut strict: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
  strict["unknown_manifest_key"] = serde_json::json!(true);
  assert!(serde_json::from_value::<Manifest>(strict).is_err());
}

#[test]
fn concurrent_installs_are_serialized_or_idempotent() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key, package) = signed_package(&directory.path().join("pkg"), "demo", "1.0.0");
  let report = verify_local_package(&package, &trusted(&key)).expect("verify");
  let store_root = directory.path().join("store");
  let store = Arc::new(PackageStore::open(&store_root).expect("store"));
  let source = PackageSource::Directory {
    path: directory.path().join("pkg"),
  };
  let barrier = Arc::new(Barrier::new(2));
  let handles: Vec<_> = (0..2)
    .map(|_| {
      let store = Arc::clone(&store);
      let package = package.clone();
      let report = report.clone();
      let source = source.clone();
      let barrier = Arc::clone(&barrier);
      std::thread::spawn(move || {
        barrier.wait();
        store.install(&package, &report, source)
      })
    })
    .collect();
  let mut successes = 0;
  for handle in handles {
    match handle.join().expect("thread") {
      Ok(record) => {
        assert_eq!(record.manifest.id, "demo");
        successes += 1;
      }
      Err(error) => assert!(
        matches!(
          error,
          DistributionError::Busy | DistributionError::AlreadyInstalled(_)
        ),
        "unexpected install error: {error}"
      ),
    }
  }
  assert!(successes >= 1, "at least one install must succeed");
  let installed = store.installed().expect("installed");
  assert_eq!(installed.len(), 1);
  let id = installed[0].manifest.id.parse().expect("id");
  let payload = store.payload_path(&id, &installed[0].manifest.version);
  assert_eq!(
    digest_bytes(&fs::read(&payload).expect("payload")),
    installed[0].manifest.payload.digest
  );
}

#[test]
fn removing_one_version_keeps_other_versions_and_cleans_directories() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key_one, one) = signed_package(&directory.path().join("one"), "demo", "1.0.0");
  let (key_two, two) = signed_package(&directory.path().join("two"), "demo", "2.0.0");
  let report_one = verify_local_package(&one, &trusted(&key_one)).expect("verify one");
  let report_two = verify_local_package(&two, &trusted(&key_two)).expect("verify two");
  let store = PackageStore::open(directory.path().join("store")).expect("store");
  store
    .install(
      &one,
      &report_one,
      PackageSource::Directory {
        path: directory.path().join("one"),
      },
    )
    .expect("install one");
  store
    .install(
      &two,
      &report_two,
      PackageSource::Directory {
        path: directory.path().join("two"),
      },
    )
    .expect("install two");
  let id = one.manifest.id.parse().expect("id");
  let one_dir = store.root().join("packages").join("demo").join("1.0.0");
  assert!(one_dir.join("payload").exists());
  store
    .remove(&id, &one.manifest.version)
    .expect("remove one");
  assert!(!one_dir.exists());
  assert!(!one_dir.join("payload").exists());
  assert_eq!(store.installed().expect("installed").len(), 1);
  assert_eq!(
    store.installed().expect("installed")[0]
      .manifest
      .version
      .to_string(),
    "2.0.0"
  );
  assert!(store.root().join("packages").join("demo").exists());
  store
    .remove(&id, &two.manifest.version)
    .expect("remove two");
  assert!(store.installed().expect("installed").is_empty());
  assert!(!store.root().join("packages").join("demo").exists());
}
