//! Repository style checks: authored files use two-space indentation, not tabs.

#![expect(clippy::expect_used, reason = "the test reads repository files")]

use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
  let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
  assert!(path.pop(), "crate directory has a parent");
  assert!(path.pop(), "crates directory has a parent");
  path
}

fn collect(dir: &Path, files: &mut Vec<PathBuf>) {
  for entry in std::fs::read_dir(dir).expect("read directory") {
    let entry = entry.expect("directory entry");
    let path = entry.path();
    if path.is_dir() {
      if path
        .file_name()
        .is_some_and(|name| name == "target" || name == ".git" || name == "advisory-db")
      {
        continue;
      }
      // Preservation-test fixtures deliberately carry a user's existing
      // whitespace, including tabs. They are labeled test data under
      // `tests/fixtures` and excluded from the authored-file tab check.
      if path
        .components()
        .any(|component| component.as_os_str() == "tests")
        && path.file_name().is_some_and(|name| name == "fixtures")
      {
        continue;
      }
      collect(&path, files);
    } else if path.extension().is_some_and(|extension| {
      matches!(
        extension.to_str(),
        Some("rs" | "kdl" | "yaml" | "yml" | "md" | "toml")
      )
    }) {
      files.push(path);
    }
  }
}

#[test]
fn authored_files_do_not_contain_tabs() {
  let root = workspace_root();
  let mut files = Vec::new();
  collect(&root, &mut files);
  files.sort();
  let mut offenders = Vec::new();
  for path in &files {
    let name = path
      .file_name()
      .and_then(|name| name.to_str())
      .unwrap_or_default();
    // Cargo.lock is generated and not authored.
    if name == "Cargo.lock" {
      continue;
    }
    let Ok(content) = std::fs::read_to_string(path) else {
      continue;
    };
    if content.contains('\t') {
      offenders.push(
        path
          .strip_prefix(&root)
          .unwrap_or(path)
          .display()
          .to_string(),
      );
    }
  }
  assert!(
    offenders.is_empty(),
    "authored files contain tab characters: {offenders:?}"
  );
}
