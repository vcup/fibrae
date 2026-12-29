//! Dependency-boundary and vocabulary tests.
//!
//! The normal dependency closure is asserted against cargo metadata, so a new
//! dependency cannot slip in without an explicit review. The public surface,
//! tests, examples, and docs are scanned for retired lifecycle vocabulary.

#![expect(clippy::expect_used, reason = "boundary tests assert on manifest data")]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

const CRATE: &str = "fibrae-manager";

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
fn normal_dependencies_are_the_reviewed_set() {
  let metadata = metadata();
  let package = package(&metadata, CRATE);
  let normal = dependency_names(package, &["normal", "build"]);
  assert_eq!(
    normal,
    BTreeSet::from([
      "fibrae".to_owned(),
      "fibrae-abi".to_owned(),
      "fibrae-artifacts".to_owned(),
      "fibrae-config".to_owned(),
      "fibrae-distribution".to_owned(),
      "fibrae-loader".to_owned(),
      "semver".to_owned(),
      "serde".to_owned(),
      "serde_json".to_owned()
    ]),
    "{CRATE} normal dependencies changed"
  );
}

#[test]
fn dependency_closure_has_no_forbidden_crate() {
  let metadata = metadata();
  let closure = closure(&metadata, CRATE);
  for forbidden in [
    "kdl",
    "oneyaml",
    "yaml-rust2",
    "fibrae-kdl",
    "fibrae-yaml",
    "ratatui",
    "crossterm",
    "egui",
    "iced",
    "gtk",
    "web-sys",
    "reqwest",
    "ureq",
    "git2",
    "notify",
    "fibrae-watcher",
  ] {
    assert!(
      !closure.contains(forbidden),
      "{CRATE} dependency closure contains forbidden crate {forbidden}"
    );
  }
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
      Some("rs" | "md")
    ) {
      out.push(path);
    }
  }
}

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
fn retired_lifecycle_vocabulary_is_absent() {
  let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
  let mut files = Vec::new();
  for directory in ["src", "tests", "examples"] {
    source_files(&root.join(directory), &mut files);
  }
  files.push(root.join("README.md"));
  files.retain(|path| path.file_name().and_then(|name| name.to_str()) != Some("boundary.rs"));
  files.sort();
  assert!(!files.is_empty(), "no manager files found to scan");
  let words = retired_vocabulary();
  let mut hits = Vec::new();
  for file in &files {
    let Ok(text) = std::fs::read_to_string(file) else {
      continue;
    };
    for (index, line) in text.lines().enumerate() {
      for token in line.split(|character: char| !(character.is_alphanumeric() || character == '_'))
      {
        let lower = token.to_ascii_lowercase();
        if words.contains(lower.as_str()) {
          hits.push(format!("{}:{}: {token}", file.display(), index + 1));
        }
      }
      let lower = line.to_ascii_lowercase();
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
    "retired lifecycle vocabulary in manager files:\n{}",
    hits.join("\n")
  );
}
