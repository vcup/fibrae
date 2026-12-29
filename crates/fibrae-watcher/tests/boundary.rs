//! Dependency-boundary tests.
//!
//! The normal dependency closure is asserted against cargo metadata, so a new
//! dependency cannot slip in without an explicit review. No other workspace
//! crate may depend on the OS watcher.

#![expect(clippy::expect_used, reason = "boundary tests assert on manifest data")]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

const CRATE: &str = "fibrae-watcher";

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
    BTreeSet::from(["fibrae-config".to_owned(), "notify".to_owned()]),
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
    "fibrae",
    "fibrae-abi",
    "fibrae-artifacts",
    "fibrae-artifacts-test-fixture",
    "fibrae-distribution",
    "fibrae-loader",
    "fibrae-manager",
    "libloading",
    "ratatui",
    "crossterm",
    "egui",
    "iced",
    "gtk",
    "web-sys",
    "reqwest",
    "ureq",
    "git2",
  ] {
    assert!(
      !closure.contains(forbidden),
      "{CRATE} dependency closure contains forbidden crate {forbidden}"
    );
  }
}

#[test]
fn only_the_watcher_crate_depends_on_an_os_watcher() {
  let metadata = metadata();
  for package in metadata["packages"].as_array().expect("packages array") {
    let name = package["name"].as_str().expect("package name");
    if name == CRATE {
      continue;
    }
    let dependencies = dependency_names(package, &["normal", "build", "dev"]);
    assert!(
      !dependencies.contains("notify"),
      "{name} must not depend on an OS watcher"
    );
  }
}

#[test]
fn public_api_and_tests_have_no_removed_vocabulary() {
  let crate_dir = workspace_root().join("crates").join(CRATE);
  let mut files = Vec::new();
  collect(&crate_dir.join("src"), &mut files);
  collect(&crate_dir.join("tests"), &mut files);
  let forbidden_words = [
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
  ];
  for (path, content) in &files {
    if path.file_name().is_some_and(|name| name == "boundary.rs") {
      continue;
    }
    for word in forbidden_words {
      assert!(
        !contains_word(content, word),
        "{} must not contain the word {word:?}",
        path.display()
      );
    }
    let lower = content.to_ascii_lowercase();
    for phrase in [
      "optional-enhancement",
      "optional enhancement",
      "optional_enhancement",
    ] {
      assert!(
        !lower.contains(phrase),
        "{} must not mention {phrase:?}",
        path.display()
      );
    }
  }
}

fn contains_word(content: &str, word: &str) -> bool {
  content
    .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
    .any(|token| token == word)
}

fn collect(dir: &std::path::Path, files: &mut Vec<(PathBuf, String)>) {
  for entry in std::fs::read_dir(dir).expect("read source directory") {
    let entry = entry.expect("directory entry");
    let path = entry.path();
    if path.is_dir() {
      collect(&path, files);
    } else if path.extension().is_some_and(|extension| extension == "rs") {
      let content = std::fs::read_to_string(&path).expect("read source file");
      files.push((path, content));
    }
  }
}
