//! Boundary tests for the native multi-plugin fixture.
//!
//! The fixture is a test-only cdylib that depends only on `fibrae-abi`. It
//! must not gain a runtime, format, loader, manager, or domain dependency, and
//! its public symbols and tests must not carry retired lifecycle vocabulary.

#![expect(clippy::expect_used, reason = "boundary tests assert on manifest data")]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

const CRATE: &str = "fibrae-artifacts-test-fixture";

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
fn dependency_closure_has_no_forbidden_crate() {
  let metadata = metadata();
  let closure = closure(&metadata, CRATE);
  for forbidden in [
    "fibrae",
    "fibrae-config",
    "fibrae-kdl",
    "fibrae-yaml",
    "fibrae-artifacts",
    "fibrae-distribution",
    "fibrae-loader",
    "fibrae-manager",
    "fibrae-watcher",
    "kdl",
    "oneyaml",
    "libloading",
    "notify",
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
  // Only the ABI leaf and the optional serde closure are present.
  let expected: BTreeSet<String> = BTreeSet::from([
    CRATE.to_owned(),
    "fibrae-abi".to_owned(),
    "proc-macro2".to_owned(),
    "quote".to_owned(),
    "serde".to_owned(),
    "serde_core".to_owned(),
    "serde_derive".to_owned(),
    "syn".to_owned(),
    "unicode-ident".to_owned(),
  ]);
  assert_eq!(closure, expected, "{CRATE} dependency closure changed");
}

#[test]
fn the_fixture_depends_only_on_the_abi_leaf() {
  let metadata = metadata();
  let package = package(&metadata, CRATE);
  let normal = dependency_names(package, &["normal", "build"]);
  assert_eq!(
    normal,
    BTreeSet::from(["fibrae-abi".to_owned()]),
    "{CRATE} normal dependencies changed"
  );
  let dev = dependency_names(package, &["dev"]);
  assert_eq!(
    dev,
    BTreeSet::from(["serde_json".to_owned()]),
    "{CRATE} dev-dependencies are limited to serde_json for metadata tests"
  );
}

#[test]
fn the_fixture_exports_the_hooks_and_provider_entries() {
  let src = workspace_root().join("crates").join(CRATE).join("src");
  let mut files = Vec::new();
  collect(&src, &mut files);
  let mut content = String::new();
  for (_, text) in &files {
    content.push_str(text);
  }
  for symbol in [
    "fibrae_artifact_init",
    "fibrae_artifact_deinit",
    "fibrae_provider_v1_alpha",
    "fibrae_provider_v1_beta",
    "fibrae_provider_v1_gamma",
  ] {
    assert!(content.contains(symbol), "the fixture exports {symbol:?}");
  }
}

#[test]
fn the_fixture_has_no_removed_lifecycle_or_domain_vocabulary() {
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
