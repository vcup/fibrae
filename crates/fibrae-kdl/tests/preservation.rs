//! Lossless KDL round-trip and edit-preservation tests.

#![expect(
  clippy::expect_used,
  reason = "tests and examples assert on fixture data"
)]

use fibrae_config::{ConfigBinding, ConfigDocument, ConfigEdit, ConfigPath, ConfigStore, Value};
use fibrae_kdl::{KdlConfigDocument, KdlConfigStore};

const COMMENTS_AND_BLANK_LINES: &str = "// leading comment\n\nserver {\n    // nested comment\n    port 8080\n\n    host localhost  // trailing comment\n}\n\n// trailing comment\n";

#[test]
fn unedited_documents_round_trip_byte_for_byte() {
  for source in [
    COMMENTS_AND_BLANK_LINES,
    "a 1\r\nb 2\r\n",
    "node\n",
    "node",
    "node \"x\"\n",
    "// c\nnode 1\n",
    "node 1; other 2\n",
  ] {
    let document = KdlConfigDocument::parse(source).expect("valid KDL");
    assert_eq!(document.render(), source);
    let reparsed = KdlConfigDocument::parse(&document.render()).expect("rendered KDL parses");
    assert_eq!(reparsed.render(), source);
  }
}

#[test]
fn editing_a_scalar_keeps_comments_and_other_nodes() {
  let source = "// leading comment\n\nserver {\n    // nested comment\n    port 8080\n\n    host localhost  // trailing comment\n}\n\n// trailing comment\n";
  let mut document = KdlConfigDocument::parse(source).expect("valid KDL");
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::keys(["server", "port"]),
      Value::Integer(9090),
    )])
    .expect("edit applies");
  let rendered = document.render();
  assert_eq!(
    rendered,
    "// leading comment\n\nserver {\n    // nested comment\n    port 9090\n\n    host localhost  // trailing comment\n}\n\n// trailing comment\n"
  );
  assert_eq!(
    document.read(&ConfigPath::keys(["server", "port"])),
    Ok(Value::Integer(9090))
  );
}

#[test]
fn failed_edits_leave_the_document_unchanged() {
  let source = "server {\n  port 8080\n}\n";
  let mut document = KdlConfigDocument::parse(source).expect("valid KDL");
  let error = document
    .apply(&[
      ConfigEdit::set(ConfigPath::keys(["server", "port"]), Value::Integer(9090)),
      ConfigEdit::remove(ConfigPath::keys(["missing"])),
    ])
    .expect_err("missing path");
  assert_eq!(error.code(), "not_found");
  assert_eq!(document.render(), source);
}

#[test]
fn inserting_a_node_matches_sibling_indentation_and_line_ending() {
  let source = "server {\r\n    port 8080\r\n}\r\n";
  let mut document = KdlConfigDocument::parse(source).expect("valid KDL");
  document
    .apply(&[ConfigEdit::insert(
      ConfigPath::keys(["server", "host"]),
      Value::String("localhost".into()),
    )])
    .expect("insert applies");
  let rendered = document.render();
  assert!(rendered.contains("    host localhost"), "{rendered:?}");
  assert!(rendered.contains("\r\n"));
  let reparsed = KdlConfigDocument::parse(&rendered).expect("rendered KDL parses");
  assert_eq!(
    reparsed.read(&ConfigPath::keys(["server", "host"])),
    Ok(Value::String("localhost".into()))
  );
}

#[test]
fn inserted_nodes_use_two_spaces_when_there_is_no_neighbour() {
  let mut document = KdlConfigDocument::parse("server {\n}\n").expect("valid KDL");
  document
    .apply(&[ConfigEdit::insert(
      ConfigPath::keys(["server", "host"]),
      Value::String("localhost".into()),
    )])
    .expect("insert applies");
  assert!(
    document.render().contains("\n  host localhost"),
    "{:?}",
    document.render()
  );
}

#[test]
fn origins_report_spans_and_the_store_round_trips_files() {
  let directory = tempfile::tempdir().expect("tempdir");
  let store = KdlConfigStore::new(directory.path());
  let binding = ConfigBinding::new("demo");
  let source = "// user comment\nserver {\n  port 8080\n}\n";
  std::fs::write(store.path(&binding), source).expect("write fixture");
  let mut document = store.open(&binding).expect("open");
  let origin = document
    .origin(&ConfigPath::keys(["server", "port"]))
    .expect("origin");
  assert!(origin.span.expect("span").start > 0);
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::keys(["server", "port"]),
      Value::Integer(9090),
    )])
    .expect("edit");
  store.save(&binding, document.as_ref()).expect("save");
  let saved = std::fs::read_to_string(store.path(&binding)).expect("read saved");
  assert_eq!(saved, "// user comment\nserver {\n  port 9090\n}\n");
  assert_eq!(store.open(&binding).expect("reopen").render(), saved);
}

#[test]
fn unsupported_generic_shapes_are_reported_without_losing_data() {
  let mut document = KdlConfigDocument::parse("list 1 2 3\n").expect("valid KDL");
  assert!(document.read(&ConfigPath::key("list")).is_err());
  let source = document.render();
  assert_eq!(source, "list 1 2 3\n");
  assert!(
    document
      .apply(&[ConfigEdit::append(
        ConfigPath::key("list"),
        Value::Integer(4)
      )])
      .is_err()
  );
  assert_eq!(document.render(), source);
}
