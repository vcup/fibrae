//! Lossless YAML round-trip and edit-preservation tests.

#![expect(
  clippy::expect_used,
  reason = "tests and examples assert on fixture data"
)]

use fibrae_config::{ConfigBinding, ConfigDocument, ConfigEdit, ConfigPath, ConfigStore, Value};
use fibrae_yaml::{YamlConfigDocument, YamlConfigStore};

const COMMENTS: &str =
  "# leading\nname: demo # inline\n\nservers:\n  - host: a\n    port: 1\n\n# footer\n";

#[test]
fn unedited_documents_round_trip_byte_for_byte() {
  for source in [
    COMMENTS,
    "a: 1\r\nb: 2\r\n",
    "a: 1",
    "empty: {}\n",
    "flow: [1, 2, 3]\n",
    "quoted: 'value'\n",
    "block: |\n  line one\n  line two\n",
    "base: &base\n  x: 1\nalias: *base\n",
    "---\na: 1\n...\n",
    "a: 1\n\n# trailing comment",
  ] {
    let document = YamlConfigDocument::parse(source).expect("valid YAML");
    assert_eq!(document.render(), source);
    let reparsed = YamlConfigDocument::parse(&document.render()).expect("rendered YAML parses");
    assert_eq!(reparsed.render(), source);
  }
}

#[test]
fn editing_a_scalar_keeps_comments_blank_lines_and_siblings() {
  let mut document = YamlConfigDocument::parse(COMMENTS).expect("valid YAML");
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::keys(["servers"]).then_index(0).then_key("port"),
      Value::Integer(2),
    )])
    .expect("edit applies");
  assert_eq!(
    document.render(),
    "# leading\nname: demo # inline\n\nservers:\n  - host: a\n    port: 2\n\n# footer\n"
  );
}

#[test]
fn insert_and_remove_keep_surrounding_layout() {
  let mut document = YamlConfigDocument::parse(COMMENTS).expect("valid YAML");
  document
    .apply(&[ConfigEdit::insert(
      ConfigPath::key("extra"),
      Value::Bool(true),
    )])
    .expect("insert applies");
  assert_eq!(
    document.render(),
    "# leading\nname: demo # inline\n\nservers:\n  - host: a\n    port: 1\n\nextra: true\n\n# footer\n"
  );
  document
    .apply(&[ConfigEdit::remove(ConfigPath::key("extra"))])
    .expect("remove applies");
  assert_eq!(document.render(), COMMENTS);
}

#[test]
fn failed_edits_leave_the_document_unchanged() {
  let mut document = YamlConfigDocument::parse(COMMENTS).expect("valid YAML");
  let error = document
    .apply(&[
      ConfigEdit::set(
        ConfigPath::keys(["servers"]).then_index(0).then_key("port"),
        Value::Integer(2),
      ),
      ConfigEdit::remove(ConfigPath::key("missing")),
    ])
    .expect_err("missing path");
  assert_eq!(error.code(), "not_found");
  assert_eq!(document.render(), COMMENTS);
}

#[test]
fn anchored_values_read_generically_and_keep_their_anchor() {
  let source = "base: &base\n  port: 8080\ncopy: *base\n";
  let document = YamlConfigDocument::parse(source).expect("valid YAML");
  assert_eq!(
    document.read(&ConfigPath::keys(["copy", "port"])),
    Ok(Value::Integer(8080))
  );
  assert_eq!(document.render(), source);
}

#[test]
fn multi_document_inputs_are_rejected_rather_than_silently_truncated() {
  assert!(YamlConfigDocument::parse("a: 1\n---\nb: 2\n").is_err());
}

#[test]
fn store_round_trips_and_uses_atomic_writes() {
  let directory = tempfile::tempdir().expect("tempdir");
  let store = YamlConfigStore::new(directory.path());
  let binding = ConfigBinding::new("demo");
  std::fs::write(store.path(&binding), COMMENTS).expect("write fixture");
  let mut document = store.open(&binding).expect("open");
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::keys(["servers"]).then_index(0).then_key("port"),
      Value::Integer(2),
    )])
    .expect("edit");
  store.save(&binding, document.as_ref()).expect("save");
  assert_eq!(
    std::fs::read_to_string(store.path(&binding)).expect("read"),
    "# leading\nname: demo # inline\n\nservers:\n  - host: a\n    port: 2\n\n# footer\n"
  );
}
