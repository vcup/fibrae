//! Workspace packaging policy: every crate is private and inherits the
//! workspace version.

#![expect(
  clippy::expect_used,
  reason = "packaging tests assert on manifest data"
)]

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn workspace_root() -> PathBuf {
  let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
  assert!(path.pop(), "crate directory has a parent");
  assert!(path.pop(), "crates directory has a parent");
  path
}

fn metadata() -> Value {
  let output = Command::new("cargo")
    .current_dir(workspace_root())
    .args(["metadata", "--format-version", "1", "--locked", "--no-deps"])
    .output()
    .expect("cargo metadata runs");
  assert!(
    output.status.success(),
    "cargo metadata failed: {}",
    String::from_utf8_lossy(&output.stderr)
  );
  serde_json::from_slice(&output.stdout).expect("cargo metadata is JSON")
}

#[test]
fn every_crate_is_unpublished_and_versioned_by_the_workspace() {
  let metadata = metadata();
  let packages = metadata["packages"].as_array().expect("packages array");
  assert!(!packages.is_empty(), "workspace has packages");
  for package in packages {
    let name = package["name"].as_str().expect("package name");
    let publish = package["publish"]
      .as_array()
      .unwrap_or_else(|| panic!("{name} publish must be an array"));
    assert!(publish.is_empty(), "{name} must not be published");
    assert_eq!(package["version"], "0.0.0", "{name} version");
  }
}
