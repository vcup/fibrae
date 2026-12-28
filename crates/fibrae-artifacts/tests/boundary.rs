//! Dependency-boundary tests for the generic artifact host (ADR-0008).
//!
//! `fibrae-artifacts` is consumer-agnostic: it owns native loading, ABI,
//! code handles, and trust but must not depend on domain crates, the runtime,
//! configuration formats, or the engine.

#![expect(clippy::expect_used, reason = "boundary tests assert on manifest data")]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

const CRATE: &str = "fibrae-artifacts";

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

#[test]
fn artifact_host_depends_on_loading_locking_and_tracing_only() {
  let metadata = metadata();
  let package = package(&metadata, CRATE);
  let normal = dependency_names(package, &["normal", "build"]);
  assert_eq!(
    normal,
    BTreeSet::from([
      "fibrae-abi".to_owned(),
      "libloading".to_owned(),
      "parking_lot".to_owned(),
      "tracing".to_owned(),
    ]),
    "fibrae-artifacts is generic: native loading, locking, tracing only"
  );
}

#[test]
fn artifact_host_has_no_domain_runtime_or_config_vocabulary() {
  let src = workspace_root().join("crates").join(CRATE).join("src");
  let mut files = Vec::new();
  collect(&src, &mut files);
  let forbidden = [
    "fibrae_config",
    "fibrae_kdl",
    "fibrae_yaml",
    "fibrae_manager",
    "around_audio_api",
    "around_commands_api",
    "around_engine",
    "around_runtime",
    "around_kdl",
    "around_loader",
    "around_extensions",
    "Codec",
    "Filter",
    "Playback",
    "Framework",
  ];
  for (path, content) in &files {
    for term in forbidden {
      assert!(
        !content.contains(term),
        "{} must not contain {term:?}",
        path.display()
      );
    }
  }
}

#[test]
fn artifact_host_has_no_removed_lifecycle_vocabulary() {
  let src = workspace_root().join("crates").join(CRATE).join("src");
  let mut files = Vec::new();
  collect(&src, &mut files);
  let forbidden = [
    "ArtifactGeneration",
    "ArtifactState",
    "ArtifactLease",
    "NoPublishedGeneration",
    "ArtifactEntry",
    "prepare(",
    "publish(",
    "acquire(",
    "acquire_at(",
    "retire(",
    "published(",
    "generations(",
    "unloaded(",
  ];
  let forbidden_words = ["lease", "leases", "generation", "generations"];
  for (path, content) in &files {
    for term in forbidden {
      assert!(
        !content.contains(term),
        "{} must not contain {term:?}",
        path.display()
      );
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
