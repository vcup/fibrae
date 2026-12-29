//! The package store never loads native code: installing and removing a
//! package whose payload is the real multi-plugin cdylib fixture copies and
//! verifies bytes only. The fixture appends `init` to an event log when its
//! code is loaded; the log stays absent. This binary contains one test so the
//! environment mutation is confined to one process.

#![expect(clippy::expect_used, reason = "test assertions use expect")]

mod support;

use std::fs;
use std::path::PathBuf;

use fibrae_abi::ArtifactId;
use fibrae_distribution::{PackageSource, PackageStore, read_local_package, verify_local_package};
use support::{FIXTURE_ARTIFACT, fixture_manifest, key_and_trust, write_package};

fn events(path: &std::path::Path) -> Vec<String> {
  fs::read_to_string(path)
    .unwrap_or_default()
    .lines()
    .map(str::to_owned)
    .collect()
}

#[test]
fn the_store_installs_and_removes_the_fixture_without_loading_it() {
  let directory = tempfile::tempdir().expect("tempdir");
  let log: PathBuf = directory.path().join("events.log");
  // SAFETY: this binary contains one test, so no other test thread observes
  // the process environment. The variable is removed before returning.
  unsafe { std::env::set_var("FIBRAE_ARTIFACT_EVENT_LOG", &log) };
  let (key, trust) = key_and_trust();
  let package_dir = directory.path().join("available").join("fixture");
  let mut manifest = fixture_manifest("1.0.0", 1);
  write_package(&package_dir, &mut manifest, &key);
  let local = read_local_package(&package_dir).expect("local package");
  let report = verify_local_package(&local, &trust).expect("verify");
  assert!(report.allowed());
  // Verification and installation never load code.
  assert!(events(&log).is_empty(), "{:?}", events(&log));
  let store = PackageStore::open(directory.path().join("store")).expect("store");
  let installed = store
    .install(
      &local,
      &report,
      PackageSource::Directory {
        path: package_dir.clone(),
      },
    )
    .expect("install");
  assert_eq!(installed.manifest.id, FIXTURE_ARTIFACT);
  let id = ArtifactId::new(FIXTURE_ARTIFACT).expect("artifact id");
  let version = manifest.version.clone();
  let payload = store.payload_path(&id, &version);
  assert!(payload.is_file(), "{}", payload.display());
  let record = store
    .record(&id, &version)
    .expect("record")
    .expect("record present");
  assert_eq!(record.manifest.id, FIXTURE_ARTIFACT);
  // The payload bytes in the store are the fixture bytes; no init or deinit
  // event was written because the library was never loaded.
  assert_eq!(
    fs::read(&payload).expect("payload"),
    fs::read(support::fixture_path()).expect("fixture")
  );
  assert!(events(&log).is_empty(), "{:?}", events(&log));
  // Removing the package removes its store files and still never loads code.
  store.remove(&id, &version).expect("remove");
  assert!(!payload.exists(), "{}", payload.display());
  assert!(store.installed().expect("installed").is_empty());
  assert!(
    !directory
      .path()
      .join("store/packages")
      .join(FIXTURE_ARTIFACT)
      .exists()
  );
  assert!(events(&log).is_empty(), "{:?}", events(&log));
  // SAFETY: single test in this binary.
  unsafe { std::env::remove_var("FIBRAE_ARTIFACT_EVENT_LOG") };
}
