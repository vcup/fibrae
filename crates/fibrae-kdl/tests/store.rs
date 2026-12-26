//! File-store atomic-write and concurrent-safety tests.
//!
//! Saves write a process-unique temporary file, fsync it, and rename it over
//! the target. These tests exercise the full store paths, not the helper in
//! isolation: successful saves leave no temporary files, a failed rename
//! cleans up, and concurrent writers sharing a process never expose a torn
//! or unknown file to readers.

#![expect(
  clippy::expect_used,
  reason = "tests assert on store results and fixture data"
)]

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Barrier, mpsc};

use fibrae_config::{ConfigBinding, ConfigEdit, ConfigPath, ConfigStore, Value};
use fibrae_kdl::{KdlConfigDocument, KdlConfigStore};

const WRITERS: usize = 8;
const ROUNDS: usize = 6;

fn document_source(writer: usize, round: usize) -> String {
  let payload = "x".repeat(2048 + writer * 37 + round * 11);
  format!("// writer {writer}\nserver {{\n  iteration {round}\n  payload \"{payload}\"\n}}\n")
}

fn directory_entries(directory: &Path) -> Vec<String> {
  let mut entries: Vec<_> = std::fs::read_dir(directory)
    .expect("read directory")
    .map(|entry| {
      entry
        .expect("directory entry")
        .file_name()
        .to_string_lossy()
        .into_owned()
    })
    .collect();
  entries.sort();
  entries
}

/// Releases the reader loop even when a writer thread panics, so a failed
/// assertion reports instead of hanging the scoped join.
struct DoneOnDrop<'a>(&'a AtomicBool);

impl Drop for DoneOnDrop<'_> {
  fn drop(&mut self) {
    self.0.store(true, Ordering::Release);
  }
}

fn iteration_of(source: &str) -> i64 {
  source
    .lines()
    .find_map(|line| line.trim().strip_prefix("iteration "))
    .and_then(|text| text.parse::<i64>().ok())
    .expect("generated source has an iteration node")
}

#[test]
fn saves_leave_no_temporary_files_and_replace_complete_content() {
  let directory = tempfile::tempdir().expect("tempdir");
  let store = KdlConfigStore::new(directory.path());
  let binding = ConfigBinding::new("demo");
  let path = store.path(&binding);
  assert_eq!(path, directory.path().join("demo.kdl"));

  let first = document_source(0, 0);
  let first_document = KdlConfigDocument::parse(&first).expect("generated document parses");
  store
    .save(&binding, &first_document)
    .expect("first save succeeds");
  assert_eq!(
    std::fs::read_to_string(&path).expect("read saved"),
    first,
    "the first save writes the complete document"
  );
  assert_eq!(
    directory_entries(directory.path()),
    vec!["demo.kdl".to_owned()],
    "a successful save leaves no temporary files"
  );

  let second = document_source(1, 2);
  let second_document = KdlConfigDocument::parse(&second).expect("generated document parses");
  store
    .save(&binding, &second_document)
    .expect("second save succeeds");
  assert_eq!(
    std::fs::read_to_string(&path).expect("read saved"),
    second,
    "the second save replaces the whole file"
  );
  assert_eq!(
    directory_entries(directory.path()),
    vec!["demo.kdl".to_owned()],
    "an overwriting save leaves no temporary files"
  );

  // A missing root directory is created by the save.
  let nested = directory.path().join("nested").join("config");
  let nested_store = KdlConfigStore::new(&nested);
  let nested_binding = ConfigBinding::new("demo");
  let document = KdlConfigDocument::parse(&first).expect("generated document parses");
  nested_store
    .save(&nested_binding, &document)
    .expect("save creates the root directory");
  assert_eq!(
    std::fs::read_to_string(nested_store.path(&nested_binding)).expect("read saved"),
    first
  );

  // A missing file opens as an empty document and saving creates it.
  let empty_dir = tempfile::tempdir().expect("tempdir");
  let empty_store = KdlConfigStore::new(empty_dir.path());
  let empty_binding = ConfigBinding::new("fresh");
  let mut document = empty_store.open(&empty_binding).expect("open missing file");
  assert_eq!(document.render(), "");
  document
    .apply(&[ConfigEdit::insert(
      ConfigPath::key("port"),
      Value::Integer(8080),
    )])
    .expect("edit an empty document");
  empty_store
    .save(&empty_binding, document.as_ref())
    .expect("save creates the file");
  assert_eq!(
    std::fs::read_to_string(empty_store.path(&empty_binding)).expect("read saved"),
    "port 8080\n"
  );
}

#[test]
fn failed_rename_removes_the_temporary_file() {
  let directory = tempfile::tempdir().expect("tempdir");
  let store = KdlConfigStore::new(directory.path());
  let binding = ConfigBinding::new("blocked");
  let path = store.path(&binding);
  // A directory at the target path makes the final rename fail.
  std::fs::create_dir(&path).expect("blocking directory");
  let document = KdlConfigDocument::parse("a 1\n").expect("valid KDL");
  let error = store
    .save(&binding, &document)
    .expect_err("renaming over a directory fails");
  assert_eq!(error.code(), "io", "{error:?}");
  assert_eq!(
    directory_entries(directory.path()),
    vec!["blocked.kdl".to_owned()],
    "the temporary file is removed when the rename fails"
  );
}

#[test]
fn concurrent_store_writes_never_expose_a_torn_file() {
  let directory = tempfile::tempdir().expect("tempdir");
  let binding = ConfigBinding::new("demo");
  let path = directory.path().join("demo.kdl");
  let expected: BTreeSet<String> = (0..WRITERS)
    .flat_map(|writer| (0..ROUNDS).map(move |round| document_source(writer, round)))
    .collect();

  // Start from a complete file so the reader always has something to open.
  std::fs::write(&path, document_source(0, 0)).expect("initial file");

  let start = Barrier::new(WRITERS);
  let done = AtomicBool::new(false);
  let reads = AtomicUsize::new(0);
  let (ready_tx, ready_rx) = mpsc::channel();

  std::thread::scope(|scope| {
    let directory_path = directory.path();
    let binding = &binding;
    let expected = &expected;
    let done = &done;
    let reads = &reads;
    let _done = DoneOnDrop(done);
    let reader = scope.spawn(move || {
      let store = KdlConfigStore::new(directory_path);
      let mut announced = false;
      while !done.load(Ordering::Acquire) {
        let document = store.open(binding).expect("concurrent open succeeds");
        let rendered = document.render();
        assert!(
          expected.contains(&rendered),
          "reader observed a torn or unknown file: {rendered:?}"
        );
        assert_eq!(
          document.read(&ConfigPath::keys(["server", "iteration"])),
          Ok(Value::Integer(iteration_of(&rendered))),
          "the rendered file must parse to its own complete content"
        );
        reads.fetch_add(1, Ordering::Relaxed);
        if !announced {
          ready_tx.send(()).expect("signal readiness");
          announced = true;
        }
        std::thread::yield_now();
      }
    });

    ready_rx
      .recv()
      .expect("reader signals readiness before writers start");
    let start = &start;
    let mut writers = Vec::with_capacity(WRITERS);
    for writer in 0..WRITERS {
      writers.push(scope.spawn(move || {
        // Each writer uses its own store, as separate processes or hosts
        // would. The store's per-instance lock therefore does not serialize
        // these writers; only the unique temporary name and atomic rename
        // keep them from colliding.
        let store = KdlConfigStore::new(directory_path);
        start.wait();
        for round in 0..ROUNDS {
          let source = document_source(writer, round);
          let document = KdlConfigDocument::parse(&source).expect("generated document parses");
          assert_eq!(document.render(), source);
          store
            .save(binding, &document)
            .expect("concurrent save succeeds");
          let saved = std::fs::read_to_string(store.path(binding)).expect("read saved");
          assert!(
            expected.contains(&saved),
            "writer {writer} round {round} read back a torn file: {saved:?}"
          );
        }
      }));
    }
    for writer in writers {
      writer.join().expect("writer thread completes");
    }
    done.store(true, Ordering::Release);
    reader.join().expect("reader thread completes");
  });

  assert!(
    reads.load(Ordering::Relaxed) > 0,
    "the reader must have observed at least one complete file"
  );
  let saved = std::fs::read_to_string(&path).expect("read final file");
  assert!(
    expected.contains(&saved),
    "the final file must be one complete write: {saved:?}"
  );
  let document = KdlConfigDocument::parse(&saved).expect("final file parses");
  assert_eq!(document.render(), saved);
  assert_eq!(
    directory_entries(directory.path()),
    vec!["demo.kdl".to_owned()],
    "concurrent saves leave no temporary files"
  );
}
