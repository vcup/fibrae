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
use fibrae_yaml::{YamlConfigDocument, YamlConfigStore, YamlStream, YamlStreamStore};

const WRITERS: usize = 8;
const ROUNDS: usize = 6;

fn document_source(writer: usize, round: usize) -> String {
  let payload = "x".repeat(2048 + writer * 37 + round * 11);
  format!("# writer {writer}\niteration: {round}\npayload: \"{payload}\"\n")
}

fn stream_source(writer: usize, round: usize) -> String {
  let payload = "y".repeat(2048 + writer * 41 + round * 13);
  format!(
    "# stream writer {writer}\n---\nwriter: {writer}\niteration: {round}\npayload: \"{payload}\"\n---\nsecond: true\n"
  )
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
    .find_map(|line| line.strip_prefix("iteration: "))
    .and_then(|text| text.parse::<i64>().ok())
    .expect("generated source has an iteration line")
}

#[test]
fn saves_leave_no_temporary_files_and_replace_complete_content() {
  let directory = tempfile::tempdir().expect("tempdir");
  let store = YamlConfigStore::new(directory.path());
  let binding = ConfigBinding::new("demo");
  let path = store.path(&binding);
  assert_eq!(path, directory.path().join("demo.yaml"));

  let first = document_source(0, 0);
  let first_document = YamlConfigDocument::parse(&first).expect("generated document parses");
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
    vec!["demo.yaml".to_owned()],
    "a successful save leaves no temporary files"
  );

  let second = document_source(1, 2);
  let second_document = YamlConfigDocument::parse(&second).expect("generated document parses");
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
    vec!["demo.yaml".to_owned()],
    "an overwriting save leaves no temporary files"
  );

  // A missing root directory is created by the save.
  let nested = directory.path().join("nested").join("config");
  let nested_store = YamlConfigStore::new(&nested);
  let nested_binding = ConfigBinding::new("demo");
  let document = YamlConfigDocument::parse(&first).expect("generated document parses");
  nested_store
    .save(&nested_binding, &document)
    .expect("save creates the root directory");
  assert_eq!(
    std::fs::read_to_string(nested_store.path(&nested_binding)).expect("read saved"),
    first
  );

  // A missing file opens as an empty document and saving creates it.
  let empty_dir = tempfile::tempdir().expect("tempdir");
  let empty_store = YamlConfigStore::new(empty_dir.path());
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
    "port: 8080\n"
  );
}

#[test]
fn stream_saves_leave_no_temporary_files() {
  let directory = tempfile::tempdir().expect("tempdir");
  let store = YamlStreamStore::new(directory.path());
  let binding = ConfigBinding::new("stream");
  let path = store.path(&binding);

  let first = stream_source(0, 0);
  let stream = YamlStream::parse(&first).expect("generated stream parses");
  assert_eq!(stream.render(), first);
  store
    .save_stream(&binding, &stream)
    .expect("first stream save succeeds");
  assert_eq!(std::fs::read_to_string(&path).expect("read saved"), first);
  assert_eq!(
    directory_entries(directory.path()),
    vec!["stream.yaml".to_owned()]
  );

  let second = stream_source(2, 3);
  let stream = YamlStream::parse(&second).expect("generated stream parses");
  store
    .save_stream(&binding, &stream)
    .expect("second stream save succeeds");
  assert_eq!(std::fs::read_to_string(&path).expect("read saved"), second);
  assert_eq!(
    directory_entries(directory.path()),
    vec!["stream.yaml".to_owned()]
  );
}

#[test]
fn failed_rename_removes_the_temporary_file() {
  let directory = tempfile::tempdir().expect("tempdir");
  let store = YamlConfigStore::new(directory.path());
  let binding = ConfigBinding::new("blocked");
  let path = store.path(&binding);
  // A directory at the target path makes the final rename fail.
  std::fs::create_dir(&path).expect("blocking directory");
  let document = YamlConfigDocument::parse("a: 1\n").expect("valid YAML");
  let error = store
    .save(&binding, &document)
    .expect_err("renaming over a directory fails");
  assert_eq!(error.code(), "io", "{error:?}");
  assert_eq!(
    directory_entries(directory.path()),
    vec!["blocked.yaml".to_owned()],
    "the temporary file is removed when the rename fails"
  );

  let stream_dir = tempfile::tempdir().expect("tempdir");
  let stream_store = YamlStreamStore::new(stream_dir.path());
  let stream_binding = ConfigBinding::new("blocked-stream");
  std::fs::create_dir(stream_store.path(&stream_binding)).expect("blocking directory");
  let stream = YamlStream::parse("a: 1\n").expect("valid stream");
  let error = stream_store
    .save_stream(&stream_binding, &stream)
    .expect_err("renaming over a directory fails");
  assert_eq!(error.code(), "io", "{error:?}");
  assert_eq!(
    directory_entries(stream_dir.path()),
    vec!["blocked-stream.yaml".to_owned()],
    "the stream temporary file is removed when the rename fails"
  );
}

#[test]
fn concurrent_config_store_writes_never_expose_a_torn_file() {
  let directory = tempfile::tempdir().expect("tempdir");
  let binding = ConfigBinding::new("demo");
  let path = directory.path().join("demo.yaml");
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
      let store = YamlConfigStore::new(directory_path);
      let mut announced = false;
      while !done.load(Ordering::Acquire) {
        let document = store.open(binding).expect("concurrent open succeeds");
        let rendered = document.render();
        assert!(
          expected.contains(&rendered),
          "reader observed a torn or unknown file: {rendered:?}"
        );
        assert_eq!(
          document.read(&ConfigPath::key("iteration")),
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
        let store = YamlConfigStore::new(directory_path);
        start.wait();
        for round in 0..ROUNDS {
          let source = document_source(writer, round);
          let document = YamlConfigDocument::parse(&source).expect("generated document parses");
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
  let document = YamlConfigDocument::parse(&saved).expect("final file parses");
  assert_eq!(document.render(), saved);
  assert_eq!(
    directory_entries(directory.path()),
    vec!["demo.yaml".to_owned()],
    "concurrent saves leave no temporary files"
  );
}

#[test]
fn concurrent_stream_store_writes_never_expose_a_torn_stream() {
  let directory = tempfile::tempdir().expect("tempdir");
  let binding = ConfigBinding::new("stream");
  let path = directory.path().join("stream.yaml");
  let expected: BTreeSet<String> = (0..WRITERS)
    .flat_map(|writer| (0..ROUNDS).map(move |round| stream_source(writer, round)))
    .collect();

  std::fs::write(&path, stream_source(0, 0)).expect("initial file");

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
      let store = YamlStreamStore::new(directory_path);
      let mut announced = false;
      while !done.load(Ordering::Acquire) {
        let stream = store
          .open_stream(binding)
          .expect("concurrent open succeeds");
        let rendered = stream.render();
        assert!(
          expected.contains(&rendered),
          "reader observed a torn or unknown stream: {rendered:?}"
        );
        assert_eq!(stream.len(), 2);
        assert_eq!(
          stream.read(1, &ConfigPath::key("second")),
          Ok(Value::Bool(true)),
          "the second document must be intact"
        );
        assert_eq!(
          stream.read(0, &ConfigPath::key("iteration")),
          Ok(Value::Integer(iteration_of(&rendered))),
          "the first document must be intact"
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
        let store = YamlStreamStore::new(directory_path);
        start.wait();
        for round in 0..ROUNDS {
          let source = stream_source(writer, round);
          let stream = YamlStream::parse(&source).expect("generated stream parses");
          assert_eq!(stream.render(), source);
          store
            .save_stream(binding, &stream)
            .expect("concurrent stream save succeeds");
          let saved = std::fs::read_to_string(store.path(binding)).expect("read saved");
          assert!(
            expected.contains(&saved),
            "writer {writer} round {round} read back a torn stream: {saved:?}"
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
    "the reader must have observed at least one complete stream"
  );
  let saved = std::fs::read_to_string(&path).expect("read final file");
  assert!(
    expected.contains(&saved),
    "the final file must be one complete write: {saved:?}"
  );
  let stream = YamlStream::parse(&saved).expect("final stream parses");
  assert_eq!(stream.render(), saved);
  assert_eq!(stream.len(), 2);
  assert_eq!(
    directory_entries(directory.path()),
    vec!["stream.yaml".to_owned()],
    "concurrent saves leave no temporary files"
  );
}
