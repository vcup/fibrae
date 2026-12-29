//! Boundary tests for the test-only integration crate.
//!
//! The crate has no normal dependencies: it exists to exercise the real
//! crates together. The normal dependency closures of the product crates are
//! asserted by each crate's own boundary tests; these tests assert the
//! integration crate stays test-only and scans every workspace crate's
//! sources and tests for retired lifecycle vocabulary.

#![expect(clippy::expect_used, reason = "boundary tests assert on manifest data")]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

const CRATE: &str = "fibrae-integration-tests";

/// Crates whose sources and tests are scanned for retired vocabulary.
const SCANNED_CRATES: &[&str] = &[
  "fibrae",
  "fibrae-abi",
  "fibrae-artifacts",
  "fibrae-artifacts-test-fixture",
  "fibrae-config",
  "fibrae-distribution",
  "fibrae-integration-tests",
  "fibrae-kdl",
  "fibrae-loader",
  "fibrae-manager",
  "fibrae-watcher",
  "fibrae-yaml",
];

/// Files that deliberately name removed vocabulary to assert rejection.
const ALLOWED_FILES: &[&str] = &["crates/fibrae-distribution/tests/distribution.rs"];

/// Files that must not be scanned for retired vocabulary.
const SKIPPED_FILES: &[&str] = &["boundary.rs"];

fn workspace_root() -> PathBuf {
  let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
  assert!(path.pop(), "crate directory has a parent");
  assert!(path.pop(), "crates directory has a parent");
  path
}

fn metadata() -> Value {
  let root = workspace_root();
  let output = Command::new("cargo")
    .current_dir(&root)
    .args([
      "metadata",
      "--format-version",
      "1",
      "--locked",
      "--all-features",
    ])
    .output()
    .expect("cargo metadata runs");
  assert!(
    output.status.success(),
    "cargo metadata failed: {}",
    String::from_utf8_lossy(&output.stderr)
  );
  serde_json::from_slice(&output.stdout).expect("cargo metadata is JSON")
}

fn package<'a>(metadata: &'a Value, name: &str) -> &'a Value {
  metadata["packages"]
    .as_array()
    .expect("packages array")
    .iter()
    .find(|package| package["name"] == name)
    .unwrap_or_else(|| panic!("package {name} is in the workspace"))
}

fn dependency_names(package: &Value, kinds: &[&str]) -> BTreeSet<String> {
  package["dependencies"]
    .as_array()
    .expect("dependencies array")
    .iter()
    .filter(|dependency| {
      let kind = dependency["kind"].as_str().unwrap_or("normal");
      kinds.contains(&kind)
    })
    .map(|dependency| dependency["name"].as_str().expect("name").to_owned())
    .collect()
}

/// The crate name of a resolve package ID.
///
/// A workspace path dependency ID ends in `#<version>`, not `#<name>@<version>`,
/// so the name must come from the package list rather than the ID text.
fn package_name<'a>(metadata: &'a Value, id: &str) -> &'a str {
  metadata["packages"]
    .as_array()
    .expect("packages array")
    .iter()
    .find(|package| package["id"].as_str() == Some(id))
    .map(|package| package["name"].as_str().expect("package name"))
    .unwrap_or_else(|| panic!("package id {id} is in the workspace metadata"))
}

fn resolve<'a>(metadata: &'a Value, name: &str) -> &'a Value {
  metadata["resolve"]["nodes"]
    .as_array()
    .expect("resolve nodes")
    .iter()
    .find(|node| {
      let id = node["id"].as_str().expect("node id");
      let package = id.rsplit_once('#').map_or(id, |(_, package)| package);
      let package_name = package.split_once('@').map_or(package, |(name, _)| name);
      package_name == name || id.contains(&format!("/{name}#"))
    })
    .unwrap_or_else(|| panic!("resolve node for {name}"))
}

/// The closure of normal (non-dev) dependencies reachable from `root`.
fn closure(metadata: &Value, root: &str) -> BTreeSet<String> {
  let mut seen: BTreeSet<String> = BTreeSet::new();
  let mut stack = vec![root.to_owned()];
  while let Some(name) = stack.pop() {
    if !seen.insert(name.clone()) {
      continue;
    }
    let node = resolve(metadata, &name);
    for dependency in node["deps"].as_array().expect("node deps") {
      let normal = dependency["dep_kinds"]
        .as_array()
        .expect("dep kinds")
        .iter()
        .any(|kind| kind["kind"].as_str().is_none_or(|kind| kind == "normal"));
      if normal {
        let id = dependency["pkg"].as_str().expect("dep package id");
        stack.push(package_name(metadata, id).to_owned());
      }
    }
  }
  seen
}

#[test]
fn the_integration_crate_has_no_normal_dependencies() {
  let metadata = metadata();
  let package = package(&metadata, CRATE);
  let normal = dependency_names(package, &["normal", "build"]);
  assert!(
    normal.is_empty(),
    "{CRATE} must have no normal or build dependencies, found {normal:?}"
  );
  let dev = dependency_names(package, &["dev"]);
  assert_eq!(
    dev,
    BTreeSet::from([
      "fibrae-abi".to_owned(),
      "fibrae-artifacts".to_owned(),
      "fibrae-artifacts-test-fixture".to_owned(),
      "fibrae-config".to_owned(),
      "fibrae-distribution".to_owned(),
      "fibrae-kdl".to_owned(),
      "fibrae-loader".to_owned(),
      "fibrae-manager".to_owned(),
      "fibrae-watcher".to_owned(),
      "semver".to_owned(),
      "serde_json".to_owned(),
      "tempfile".to_owned(),
    ]),
    "{CRATE} dev-dependencies changed"
  );
  let closure = closure(&metadata, CRATE);
  assert_eq!(
    closure,
    BTreeSet::from([CRATE.to_owned()]),
    "{CRATE} has no normal dependency closure"
  );
}

#[test]
fn the_closure_helper_sees_workspace_crates() {
  // A workspace path dependency ID ends in `#<version>`, not
  // `#<name>@<version>`. If the closure helper regresses to parsing the ID
  // text, workspace crates vanish from the closure and every forbidden-crate
  // assertion silently passes. This test pins the helper's behavior on the
  // manager, whose closure must include the loader, artifacts, config, and
  // the kernel.
  let metadata = metadata();
  let closure = closure(&metadata, "fibrae-manager");
  for expected in [
    "fibrae",
    "fibrae-abi",
    "fibrae-artifacts",
    "fibrae-config",
    "fibrae-distribution",
    "fibrae-loader",
  ] {
    assert!(
      closure.contains(expected),
      "the manager closure must contain {expected}: {closure:?}"
    );
  }
  for forbidden in [
    "kdl",
    "fibrae-kdl",
    "fibrae-watcher",
    "notify",
    "iced",
    "gtk",
    "web-sys",
    "reqwest",
    "ureq",
    "git2",
  ] {
    assert!(
      !closure.contains(forbidden),
      "the manager closure must not contain {forbidden}: {closure:?}"
    );
  }
}

#[test]
fn every_workspace_crate_has_a_boundary_test() {
  let metadata = metadata();
  let members: BTreeSet<String> = metadata["workspace_members"]
    .as_array()
    .expect("workspace members")
    .iter()
    .map(|id| id.as_str().expect("member id").to_owned())
    .collect();
  let mut checked = 0usize;
  for package in metadata["packages"].as_array().expect("packages array") {
    let id = package["id"].as_str().expect("package id");
    if !members.contains(id) {
      continue;
    }
    let name = package["name"].as_str().expect("package name");
    let directory = package["manifest_path"].as_str().expect("manifest path");
    let directory = Path::new(directory)
      .parent()
      .expect("crate directory")
      .to_path_buf();
    assert!(
      directory.join("tests").join("boundary.rs").is_file(),
      "{name} has no tests/boundary.rs"
    );
    checked += 1;
  }
  assert_eq!(
    checked,
    SCANNED_CRATES.len(),
    "every workspace crate is checked"
  );
}

fn source_files(directory: &Path, out: &mut Vec<PathBuf>) {
  let Ok(entries) = std::fs::read_dir(directory) else {
    return;
  };
  for entry in entries.flatten() {
    let path = entry.path();
    if path.is_dir() {
      source_files(&path, out);
    } else if matches!(
      path.extension().and_then(|extension| extension.to_str()),
      Some("rs")
    ) {
      out.push(path);
    }
  }
}

/// Retired lifecycle and capability vocabulary. The scanner's own list is the
/// only place the words may appear outside the explicit allowlist.
fn retired_vocabulary() -> BTreeSet<&'static str> {
  BTreeSet::from([
    "plan",
    "plans",
    "approval",
    "approvals",
    "confirmation",
    "confirmations",
    "lease",
    "leases",
    "generation",
    "generations",
    "capability",
    "capabilities",
    "redacted",
    "redaction",
  ])
}

#[test]
fn workspace_sources_and_tests_have_no_retired_vocabulary() {
  let root = workspace_root();
  let mut files = Vec::new();
  for crate_name in SCANNED_CRATES {
    for directory in ["src", "tests", "examples"] {
      source_files(
        &root.join("crates").join(crate_name).join(directory),
        &mut files,
      );
    }
  }
  files.sort();
  assert!(!files.is_empty(), "no source files found to scan");
  let words = retired_vocabulary();
  let mut hits = Vec::new();
  let mut scanned = 0usize;
  for file in &files {
    let relative = file
      .strip_prefix(&root)
      .unwrap_or(file)
      .to_string_lossy()
      .replace('\\', "/");
    if SKIPPED_FILES
      .iter()
      .any(|name| file.file_name().is_some_and(|file_name| file_name == *name))
      || ALLOWED_FILES.iter().any(|allowed| *allowed == relative)
    {
      continue;
    }
    let Ok(text) = std::fs::read_to_string(file) else {
      continue;
    };
    scanned += 1;
    for (index, line) in text.lines().enumerate() {
      let lower = line.to_ascii_lowercase();
      for token in lower.split(|character: char| !(character.is_alphanumeric() || character == '_'))
      {
        if words.contains(token) {
          hits.push(format!("{}:{}: {token}", file.display(), index + 1));
        }
      }
      for phrase in [
        "optional-enhancement",
        "optional enhancement",
        "optional_enhancement",
      ] {
        if lower.contains(phrase) {
          hits.push(format!("{}:{}: {phrase}", file.display(), index + 1));
        }
      }
    }
  }
  assert!(
    hits.is_empty(),
    "retired vocabulary in workspace sources and tests:\n{}",
    hits.join("\n")
  );
  assert!(
    scanned > 60,
    "the scan should cover the workspace; only {scanned} files scanned"
  );
}

#[test]
fn every_workspace_crate_manifest_inherits_version_and_publish() {
  let root = workspace_root();
  for crate_name in SCANNED_CRATES {
    let manifest = root.join("crates").join(crate_name).join("Cargo.toml");
    let text = std::fs::read_to_string(&manifest)
      .unwrap_or_else(|error| panic!("could not read {}: {error}", manifest.display()));
    assert!(
      text.contains("version.workspace = true"),
      "{crate_name} must inherit the workspace version"
    );
    assert!(
      text.contains("publish.workspace = true"),
      "{crate_name} must inherit the workspace publish policy"
    );
  }
}
