//! Dependency-boundary and public-API vocabulary tests (ADR-0001, ADR-0007).
//!
//! The kernel must stay consumer-agnostic: no domain crate, no KDL, no native
//! loading, no audio, no async runtime. These tests read the workspace's own
//! `cargo metadata` output and the kernel's public source, so they fail on a
//! dependency or a vocabulary leak even when the code compiles.

#![expect(
  clippy::expect_used,
  reason = "boundary tests assert on manifest data; a panic is the failure report"
)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

const KERNEL: &str = "fibrae";

/// Crates the kernel's dependency closure must never contain.
const FORBIDDEN: &[&str] = &[
  "kdl",
  "libloading",
  "stabby",
  "stabby-abi",
  "cpal",
  "tokio",
  "tokio-util",
  "clap",
  "serde",
  "serde_json",
  "tracing",
  "tracing-subscriber",
  "fibrae-config",
  "fibrae-kdl",
  "fibrae-yaml",
  "fibrae-manager",
  "fibrae-distribution",
  "fibrae-abi",
  "fibrae-artifacts",
  "fibrae-loader",
  "fibrae-watcher",
  "notify",
  "oneyaml",
  "clap",
  "reqwest",
  "ureq",
  "git2",
  "ratatui",
  "crossterm",
  "egui",
  "iced",
  "gtk",
  "web-sys",
];

/// Vocabulary that belongs to consumers, not to the kernel.
const FORBIDDEN_VOCABULARY: &[&str] = &[
  "codec",
  "playback",
  "playlist",
  "federation",
  "library",
  "kdl",
  "plugin.toml",
  "wav",
  "cpal",
  "alsa",
  "ipc",
  "ffmpeg",
  "music",
  "audio",
  "filter chain",
  "stream url",
  "around",
  "loimi",
];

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

fn resolve<'a>(metadata: &'a Value, name: &str) -> &'a Value {
  metadata["resolve"]["nodes"]
    .as_array()
    .expect("resolve nodes")
    .iter()
    .find(|node| {
      let id = node["id"].as_str().expect("node id");
      id.contains(&format!("/{name}#")) || id.starts_with(&format!("{name} ")) || id == name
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
        stack.push(dependency["name"].as_str().expect("dep name").to_owned());
      }
    }
  }
  seen
}

#[test]
fn kernel_has_no_normal_dependencies() {
  let metadata = metadata();
  let kernel = package(&metadata, KERNEL);
  let normal = dependency_names(kernel, &["normal", "build"]);
  assert!(
    normal.is_empty(),
    "fibrae must have no normal or build dependencies, found {normal:?}"
  );
  let dev = dependency_names(kernel, &["dev"]);
  assert_eq!(
    dev,
    BTreeSet::from(["serde_json".to_owned()]),
    "fibrae dev-dependencies are limited to serde_json for metadata tests"
  );
}

#[test]
fn kernel_dependency_closure_has_no_forbidden_crate() {
  let metadata = metadata();
  let closure = closure(&metadata, KERNEL);
  for forbidden in FORBIDDEN {
    assert!(
      !closure.contains(*forbidden),
      "fibrae dependency closure contains forbidden crate {forbidden}"
    );
  }
  // The closure is empty of normal deps: only the kernel itself.
  assert_eq!(
    closure,
    BTreeSet::from([KERNEL.to_owned()]),
    "fibrae closure should contain only the kernel"
  );
}

/// Strip line and block comments so documentation may name forbidden concepts
/// when stating that the kernel does not depend on them.
fn code_only(content: &str) -> String {
  let mut out = String::new();
  let mut chars = content.chars().peekable();
  let mut in_block = false;
  while let Some(ch) = chars.next() {
    if in_block {
      if ch == '*' && chars.peek() == Some(&'/') {
        chars.next();
        in_block = false;
      }
      continue;
    }
    if ch == '/' && chars.peek() == Some(&'/') {
      for next in chars.by_ref() {
        if next == '\n' {
          out.push('\n');
          break;
        }
      }
      continue;
    }
    if ch == '/' && chars.peek() == Some(&'*') {
      chars.next();
      in_block = true;
      continue;
    }
    out.push(ch);
  }
  out
}

fn public_sources() -> Vec<(PathBuf, String)> {
  let src = workspace_root().join("crates").join(KERNEL).join("src");
  let mut files = Vec::new();
  collect(&src, &mut files);
  files.sort();
  files
}

fn collect(dir: &Path, files: &mut Vec<(PathBuf, String)>) {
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

#[test]
fn kernel_public_api_has_no_domain_vocabulary() {
  for (path, content) in public_sources() {
    let lower = code_only(&content).to_lowercase();
    for term in FORBIDDEN_VOCABULARY {
      assert!(
        !lower.contains(term),
        "kernel source {} mentions consumer vocabulary {term:?}",
        path.display()
      );
    }
  }
}

/// Retired lifecycle, capability, and redaction vocabulary that must not
/// appear in the kernel's sources or tests. The scanner's own list is the
/// only place the words may appear.
const RETIRED_VOCABULARY: &[&str] = &[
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

#[test]
fn kernel_sources_and_tests_have_no_retired_vocabulary() {
  let crate_dir = workspace_root().join("crates").join(KERNEL);
  let mut files = Vec::new();
  collect(&crate_dir.join("src"), &mut files);
  collect(&crate_dir.join("tests"), &mut files);
  assert!(!files.is_empty(), "the kernel has source files to scan");
  for (path, content) in &files {
    if path.file_name().is_some_and(|name| name == "boundary.rs") {
      continue;
    }
    for word in RETIRED_VOCABULARY {
      let found = content
        .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .any(|token| token == *word);
      assert!(
        !found,
        "kernel file {} must not contain the word {word:?}",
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
        "kernel file {} must not mention {phrase:?}",
        path.display()
      );
    }
  }
}

#[test]
fn kernel_public_vocabulary_is_the_adr_list() {
  // Every `pub` item name in the kernel's public surface must come from the
  // reviewed kernel vocabulary (ADR-0001, ADR-0007) or be a structural helper
  // (error variants, snapshot fields, trait methods). This is a coarse guard
  // against domain concepts entering the API; the exact public surface is
  // reviewed in ADR-0001 and ADR-0007.
  let allowed = [
    "runtime",
    "runtimehandle",
    "localruntime",
    "context",
    "key",
    "keyid",
    "realm",
    "realmkey",
    "realmmap",
    "provider",
    "serviceref",
    "registration",
    "effect",
    "inverse",
    "invctx",
    "fiber",
    "fiberid",
    "lifecycle",
    "plugin",
    "pluginref",
    "plugindescriptor",
    "effectiter",
    "progress",
    "executor",
    "taskhandle",
    "eventkey",
    "eventkeyid",
    "snapshot",
    "runtimesnapshot",
    "fibersnapshot",
    "diagnostic",
    "diagnostickind",
    "action",
    "stepoutcome",
    "runerror",
    "shutdownreport",
    "flushreport",
    "mountoptions",
    "committedview",
    "failure",
    "failurekind",
    "interceptmeta",
    "pluginerror",
    "effecterror",
    "runtimeerror",
    "driver_step_limit",
  ];
  for (path, content) in public_sources() {
    for line in content.lines() {
      if line.starts_with(' ') || line.starts_with('\t') {
        continue;
      }
      let trimmed = line.trim();
      let Some(rest) = trimmed.strip_prefix("pub ") else {
        continue;
      };
      if rest.starts_with('(') || rest.starts_with("use ") || rest.starts_with("mod ") {
        continue;
      }
      let name = rest
        .trim_start_matches("const ")
        .trim_start_matches("fn ")
        .trim_start_matches("struct ")
        .trim_start_matches("enum ")
        .trim_start_matches("trait ")
        .trim_start_matches("type ")
        .trim_start_matches("async ")
        .trim_start_matches("unsafe ")
        .split(['<', '(', ':', ' ', '{', ';'])
        .next()
        .unwrap_or_default()
        .to_lowercase();
      if name.is_empty() {
        continue;
      }
      assert!(
        allowed.contains(&name.as_str()),
        "kernel source {} exposes public type or item {name:?} outside the reviewed kernel vocabulary",
        path.display()
      );
    }
  }
}
