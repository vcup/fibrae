//! Fixture-driven byte-preservation, edit, and transaction tests.
//!
//! The files under `tests/fixtures/` are checked in verbatim and included with
//! `include_str!`, so every round-trip assertion compares the exact bytes on
//! disk, including CRLF line endings and the absence of a trailing newline.

#![expect(clippy::expect_used, reason = "tests assert on fixture data")]

use fibrae_config::{ConfigDocument, ConfigEdit, ConfigError, ConfigPath, Mapping, Value};
use fibrae_yaml::{YamlConfigDocument, YamlStream};
use oneyaml::Schema;

const COMMENTS: &str = include_str!("fixtures/comments.yaml");
const BLANK_LINES: &str = include_str!("fixtures/blank_lines.yaml");
const TRAILING_NEWLINE: &str = include_str!("fixtures/trailing_newline.yaml");
const NO_TRAILING_NEWLINE: &str = include_str!("fixtures/no_trailing_newline.yaml");
const CRLF: &str = include_str!("fixtures/crlf.yaml");
const CRLF_NO_TRAILING_NEWLINE: &str = include_str!("fixtures/crlf_no_trailing_newline.yaml");
const QUOTED: &str = include_str!("fixtures/quoted.yaml");
const BLOCK_SCALARS: &str = include_str!("fixtures/block_scalars.yaml");
const ANCHORS: &str = include_str!("fixtures/anchors.yaml");
const TAGS: &str = include_str!("fixtures/tags.yaml");
const MERGE_KEYS: &str = include_str!("fixtures/merge_keys.yaml");
const FLOW: &str = include_str!("fixtures/flow.yaml");
const DIRECTIVES: &str = include_str!("fixtures/directives.yaml");
const DOCUMENT_MARKERS: &str = include_str!("fixtures/document_markers.yaml");
const STREAM: &str = include_str!("fixtures/stream.yaml");
const YAML11_DIRECTIVE: &str = include_str!("fixtures/yaml11_directive.yaml");

/// Malformed inputs that must be rejected by both parse entry points. The
/// cases cover unterminated collections and quotes, invalid escapes and
/// indentation, duplicate keys, undefined aliases, malformed properties,
/// directives, and block headers, and unquoted inline colons.
const INVALID_INPUTS: &[&str] = &[
  "a: [1, 2\n",
  "a: {b: 1\n",
  "a: 'unterminated\n",
  "a: \"bad \\q escape\"\n",
  "a:\n\tb: 1\n",
  "a: 1\n- b\n",
  "a: 1\n  b: 2\n",
  "a: 1\na: 2\n",
  "a: *missing\n",
  "a: ! !custom 1\n",
  "a: & 1\n",
  "a: &x 1\nb: &y *x\n",
  "%YAML 1.2\n",
  "%YAML 1.2\n---\na: !e!foo bar\n",
  "a: |x\n  b\n",
  "key: value: nested\n",
  "a: 1\n[b\n",
  "a: 1\n---\nb: [2\n",
  include_str!("fixtures/invalid.yaml"),
];

fn parse(source: &str) -> YamlConfigDocument {
  YamlConfigDocument::parse(source).expect("fixture is valid YAML")
}

fn assert_round_trip(source: &str) -> YamlConfigDocument {
  let document = parse(source);
  assert_eq!(
    document.render(),
    source,
    "an unedited document must render byte-identically"
  );
  let reparsed = parse(&document.render());
  assert_eq!(
    reparsed.render(),
    source,
    "reparsing a rendered document must render byte-identically"
  );
  document
}

fn assert_idempotent(document: &YamlConfigDocument) {
  let rendered = document.render();
  assert_eq!(document.render(), rendered, "render must be idempotent");
  let reparsed = parse(&rendered);
  assert_eq!(
    reparsed.render(),
    rendered,
    "reparsing after render must be byte-identical"
  );
}

fn assert_untouched(rendered: &str, prefix: &str, suffix: &str) {
  assert!(
    rendered.starts_with(prefix),
    "untouched prefix changed: {rendered:?}"
  );
  assert!(
    rendered.ends_with(suffix),
    "untouched suffix changed: {rendered:?}"
  );
}

fn assert_crlf(rendered: &str) {
  let bytes = rendered.as_bytes();
  for (index, byte) in bytes.iter().enumerate() {
    if *byte == b'\n' {
      assert!(
        index > 0 && bytes[index - 1] == b'\r',
        "bare LF at byte {index} in {rendered:?}"
      );
    }
  }
}

#[test]
fn every_fixture_round_trips_and_reparses_idempotently() {
  for source in [
    COMMENTS,
    BLANK_LINES,
    TRAILING_NEWLINE,
    NO_TRAILING_NEWLINE,
    CRLF,
    CRLF_NO_TRAILING_NEWLINE,
    QUOTED,
    BLOCK_SCALARS,
    ANCHORS,
    TAGS,
    MERGE_KEYS,
    FLOW,
    DIRECTIVES,
    DOCUMENT_MARKERS,
    YAML11_DIRECTIVE,
    "",
  ] {
    let document = assert_round_trip(source);
    assert_idempotent(&document);
    let first = document.read(&ConfigPath::empty());
    let second = document.read(&ConfigPath::empty());
    assert_eq!(first, second, "reads must be idempotent for {source:?}");
  }

  let stream = YamlStream::parse(STREAM).expect("stream fixture is valid YAML");
  assert_eq!(stream.render(), STREAM);
  assert_eq!(stream.len(), 2);
  let reparsed = YamlStream::parse(&stream.render()).expect("rendered stream reparses");
  assert_eq!(reparsed.render(), STREAM);
  assert_eq!(reparsed.len(), 2);
}

#[test]
fn malformed_input_returns_a_typed_parse_error_and_no_document() {
  for source in INVALID_INPUTS {
    let error = YamlConfigDocument::parse(source).expect_err("malformed YAML must be rejected");
    assert!(
      matches!(error, ConfigError::Parse(_)),
      "document parse error must be typed: {source:?}: {error:?}"
    );
    assert_eq!(error.code(), "parse", "{source:?}: {error}");
    assert!(
      error.to_string().starts_with("configuration parse error:"),
      "{source:?}: {error}"
    );

    let error = YamlStream::parse(source).expect_err("malformed YAML must be rejected");
    assert!(
      matches!(error, ConfigError::Parse(_)),
      "stream parse error must be typed: {source:?}: {error:?}"
    );
    assert_eq!(error.code(), "parse", "{source:?}: {error}");
  }
}

#[test]
fn multi_document_input_is_rejected_by_the_document_api_and_read_by_the_stream_api() {
  let source = "a: 1\n---\nb: 2\n";
  let error = YamlConfigDocument::parse(source).expect_err("one document API rejects streams");
  assert!(matches!(error, ConfigError::Parse(_)), "{error:?}");
  assert_eq!(error.code(), "parse");
  let stream = YamlStream::parse(source).expect("stream API reads both documents");
  assert_eq!(stream.len(), 2);
  assert_eq!(stream.render(), source);

  let error = YamlConfigDocument::parse(STREAM).expect_err("the stream fixture is multi-document");
  assert!(matches!(error, ConfigError::Parse(_)), "{error:?}");
}

#[test]
fn an_empty_stream_is_empty_and_rejects_document_edits() {
  let mut stream = YamlStream::parse("").expect("empty stream");
  assert!(stream.is_empty());
  assert_eq!(stream.len(), 0);
  assert_eq!(stream.render(), "");
  assert!(stream.document(0).is_none());
  let error = stream
    .apply(
      0,
      &[ConfigEdit::set(ConfigPath::empty(), Value::Integer(1))],
    )
    .expect_err("an empty stream has no document to edit");
  assert!(matches!(error, ConfigError::InvalidEdit(_)), "{error:?}");
  assert_eq!(stream.render(), "");
}

#[test]
fn comments_move_with_their_entries_and_surrounding_text_stays() {
  let source = COMMENTS;
  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::remove(ConfigPath::key("a"))])
    .expect("remove a");
  assert_eq!(
    document.render(),
    "# document header\n---\n# about b\nb: 2  # inline b\n# footer\n"
  );
  assert_untouched(&document.render(), "# document header\n---\n", "# footer\n");
  assert_idempotent(&document);

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::remove(ConfigPath::key("b"))])
    .expect("remove b");
  assert_eq!(
    document.render(),
    "# document header\n---\n# about a\na: 1  # inline a\n# footer\n"
  );
  assert_untouched(&document.render(), "# document header\n---\n", "# footer\n");

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::insert(ConfigPath::key("c"), Value::Integer(3))])
    .expect("insert c");
  assert_eq!(
    document.render(),
    "# document header\n---\n# about a\na: 1  # inline a\n# about b\nb: 2  # inline b\nc: 3\n# footer\n"
  );
  assert_untouched(&document.render(), "# document header\n---\n", "# footer\n");

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(ConfigPath::key("a"), Value::Integer(10))])
    .expect("set a");
  assert_eq!(
    document.render(),
    "# document header\n---\n# about a\na: 10  # inline a\n# about b\nb: 2  # inline b\n# footer\n"
  );
  assert_untouched(&document.render(), "# document header\n---\n", "# footer\n");
  assert_idempotent(&document);
}

#[test]
fn blank_lines_and_indentation_stay_for_nested_edits() {
  let source = BLANK_LINES;
  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::keys(["server", "port"]),
      Value::Integer(9090),
    )])
    .expect("set port");
  assert_eq!(
    document.render(),
    "# header\n\nserver:\n  # keep this comment\n  port: 9090\n\n  host: localhost\n\n# footer\n"
  );
  assert_untouched(&document.render(), "# header\n\nserver:\n", "\n# footer\n");

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::insert(
      ConfigPath::keys(["server", "tls"]),
      Value::Bool(true),
    )])
    .expect("insert tls");
  assert_eq!(
    document.render(),
    "# header\n\nserver:\n  # keep this comment\n  port: 8080\n\n  host: localhost\n\n  tls: true\n\n# footer\n"
  );
  assert_untouched(&document.render(), "# header\n\nserver:\n", "\n# footer\n");

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::remove(ConfigPath::keys(["server", "host"]))])
    .expect("remove host");
  assert_eq!(
    document.render(),
    "# header\n\nserver:\n  # keep this comment\n  port: 8080\n\n# footer\n"
  );
  assert_untouched(&document.render(), "# header\n\nserver:\n", "\n# footer\n");
  assert_idempotent(&document);
}

#[test]
fn crlf_line_endings_stay_for_edits_and_inserts() {
  let source = CRLF;
  assert!(source.contains("\r\n"));
  assert_crlf(source);

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::key("name"),
      Value::String("other".into()),
    )])
    .expect("set name");
  assert_eq!(
    document.render(),
    "# crlf header\r\nname: other  # inline\r\nlist:\r\n  - a\r\n  - b\r\n\r\n# footer\r\n"
  );
  assert_crlf(&document.render());
  assert_untouched(&document.render(), "# crlf header\r\n", "# footer\r\n");
  assert_idempotent(&document);

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::insert(
      ConfigPath::key("added"),
      Value::Integer(1),
    )])
    .expect("insert added");
  assert_eq!(
    document.render(),
    "# crlf header\r\nname: demo  # inline\r\nlist:\r\n  - a\r\n  - b\r\nadded: 1\r\n\r\n# footer\r\n"
  );
  assert_crlf(&document.render());
  assert_untouched(&document.render(), "# crlf header\r\n", "# footer\r\n");

  let mut document = assert_round_trip(CRLF_NO_TRAILING_NEWLINE);
  assert!(!document.render().ends_with('\n'));
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::key("name"),
      Value::String("other".into()),
    )])
    .expect("set name");
  assert_eq!(document.render(), "# crlf no newline\r\nname: other");
  assert_crlf(&document.render());
  assert!(!document.render().ends_with('\n'));
  assert_idempotent(&document);
}

#[test]
fn trailing_newline_state_is_preserved_for_edits_and_inserts() {
  let mut document = assert_round_trip(TRAILING_NEWLINE);
  assert!(document.render().ends_with('\n'));
  document
    .apply(&[ConfigEdit::insert(
      ConfigPath::key("added"),
      Value::Integer(2),
    )])
    .expect("insert added");
  assert_eq!(document.render(), "# header\nname: demo\nadded: 2\n");
  assert!(document.render().ends_with('\n'));
  assert_idempotent(&document);

  let source = NO_TRAILING_NEWLINE;
  assert!(!source.ends_with('\n'));
  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(ConfigPath::key("value"), Value::Integer(2))])
    .expect("set value");
  assert_eq!(document.render(), "# header\nname: demo\nvalue: 2");
  assert!(!document.render().ends_with('\n'));
  assert_idempotent(&document);

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::insert(
      ConfigPath::key("added"),
      Value::Integer(3),
    )])
    .expect("insert added");
  assert_eq!(
    document.render(),
    "# header\nname: demo\nvalue: 1\nadded: 3"
  );
  assert!(!document.render().ends_with('\n'));
  assert_untouched(
    &document.render(),
    "# header\nname: demo\n",
    "value: 1\nadded: 3",
  );
}

#[test]
fn quoted_values_keep_their_style_and_escapes_until_edited() {
  let source = QUOTED;
  let document = assert_round_trip(source);
  assert_eq!(
    document.read(&ConfigPath::key("single")),
    Ok(Value::String("it's quoted".into()))
  );
  assert_eq!(
    document.read(&ConfigPath::key("double")),
    Ok(Value::String("line one\nline two\t\u{e9}\"q\"".into()))
  );
  assert_eq!(
    document.read(&ConfigPath::key("plain")),
    Ok(Value::String("value".into()))
  );

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::key("single"),
      Value::String("plain value".into()),
    )])
    .expect("set single");
  assert_eq!(
    document.render(),
    r#"# quoted values
single: 'plain value'  # single
double: "line one\nline two\t\u00e9\"q\""  # double
plain: value
"#
  );
  assert_untouched(
    &document.render(),
    "# quoted values\nsingle: ",
    "  # single\ndouble: \"line one\\nline two\\t\\u00e9\\\"q\\\"\"  # double\nplain: value\n",
  );
  assert_idempotent(&document);

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::key("double"),
      Value::String("needs: quoting".into()),
    )])
    .expect("set double");
  assert_eq!(
    document.render(),
    r#"# quoted values
single: 'it''s quoted'  # single
double: "needs: quoting"  # double
plain: value
"#
  );
  assert_idempotent(&document);

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::key("plain"),
      Value::String("new\nline".into()),
    )])
    .expect("set plain");
  assert_eq!(
    document.render(),
    r#"# quoted values
single: 'it''s quoted'  # single
double: "line one\nline two\t\u00e9\"q\""  # double
plain: "new\nline"
"#
  );
  assert_untouched(
    &document.render(),
    "# quoted values\n",
    "\nplain: \"new\\nline\"\n",
  );
  assert_idempotent(&document);
}

#[test]
fn escape_lines_and_block_scalars_keep_their_exact_style() {
  let source = BLOCK_SCALARS;
  let document = assert_round_trip(source);
  assert_eq!(
    document.read(&ConfigPath::key("continued")),
    Ok(Value::String("one two".into()))
  );
  assert_eq!(
    document.read(&ConfigPath::key("escaped")),
    Ok(Value::String("line one\nline two\t\u{e9}\"q\"".into()))
  );
  assert_eq!(
    document.read(&ConfigPath::key("single")),
    Ok(Value::String("it's".into()))
  );
  assert_eq!(
    document.read(&ConfigPath::key("literal")),
    Ok(Value::String("one\ntwo".into()))
  );
  assert_eq!(
    document.read(&ConfigPath::key("literal_keep")),
    Ok(Value::String("three\n\n".into()))
  );
  assert_eq!(
    document.read(&ConfigPath::key("folded")),
    Ok(Value::String("four five".into()))
  );
  assert_eq!(
    document.read(&ConfigPath::key("indented")),
    Ok(Value::String("  six\n  seven\n".into()))
  );

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::key("single"),
      Value::String("changed".into()),
    )])
    .expect("set single");
  assert_eq!(
    document.render(),
    r#"# block scalars and escape lines
continued: "one \
  two"
escaped: "line one\nline two\t\u00e9\"q\""
single: 'changed'
literal: |-
  one
  two
literal_keep: |+
  three

folded: >-
  four
  five
indented: |2
    six
    seven
# footer
"#
  );
  assert_untouched(
    &document.render(),
    "# block scalars and escape lines\n",
    "# footer\n",
  );
  assert_idempotent(&document);

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::key("literal"),
      Value::String("changed\nline".into()),
    )])
    .expect("set literal");
  assert_eq!(
    document.render(),
    r#"# block scalars and escape lines
continued: "one \
  two"
escaped: "line one\nline two\t\u00e9\"q\""
single: 'it''s'
literal: |-
  changed
  line
literal_keep: |+
  three

folded: >-
  four
  five
indented: |2
    six
    seven
# footer
"#
  );
  assert_idempotent(&document);

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::key("folded"),
      Value::String("five\nsix".into()),
    )])
    .expect("set folded");
  assert_eq!(
    document.render(),
    r#"# block scalars and escape lines
continued: "one \
  two"
escaped: "line one\nline two\t\u00e9\"q\""
single: 'it''s'
literal: |-
  one
  two
literal_keep: |+
  three

folded: >-
  five

  six
indented: |2
    six
    seven
# footer
"#
  );
  assert_eq!(
    document.read(&ConfigPath::key("folded")),
    Ok(Value::String("five\nsix".into()))
  );
  assert_idempotent(&document);

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::insert(
      ConfigPath::key("extra"),
      Value::Integer(1),
    )])
    .expect("insert extra");
  assert_eq!(
    document.render(),
    r#"# block scalars and escape lines
continued: "one \
  two"
escaped: "line one\nline two\t\u00e9\"q\""
single: 'it''s'
literal: |-
  one
  two
literal_keep: |+
  three

folded: >-
  four
  five
indented: |2
    six
    seven
extra: 1
# footer
"#
  );
  assert_untouched(
    &document.render(),
    "# block scalars and escape lines\n",
    "# footer\n",
  );
  assert_idempotent(&document);
}

#[test]
fn anchors_and_aliases_read_through_and_edit_through() {
  let source = ANCHORS;
  let document = assert_round_trip(source);
  assert_eq!(
    document.read(&ConfigPath::keys(["service", "database", "port"])),
    Ok(Value::Integer(8080))
  );
  assert_eq!(
    document.read(&ConfigPath::keys(["defaults", "host"])),
    Ok(Value::String("localhost".into()))
  );

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::keys(["service", "database", "port"]),
      Value::Integer(9090),
    )])
    .expect("edit through the alias");
  assert_eq!(
    document.render(),
    "# shared defaults\ndefaults: &defaults  # anchored mapping\n  host: localhost\n  port: 9090\nservice:\n  database: *defaults\n  retries: 3\n"
  );
  assert_eq!(
    document.read(&ConfigPath::keys(["defaults", "port"])),
    Ok(Value::Integer(9090))
  );
  assert_untouched(
    &document.render(),
    "# shared defaults\ndefaults: &defaults  # anchored mapping\n",
    "service:\n  database: *defaults\n  retries: 3\n",
  );
  assert_idempotent(&document);

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::insert(
      ConfigPath::keys(["service", "database", "timeout"]),
      Value::Integer(5),
    )])
    .expect("insert through the alias");
  assert_eq!(
    document.render(),
    "# shared defaults\ndefaults: &defaults  # anchored mapping\n  host: localhost\n  port: 8080\n  timeout: 5\nservice:\n  database: *defaults\n  retries: 3\n"
  );
  assert_eq!(
    document.read(&ConfigPath::keys(["defaults", "timeout"])),
    Ok(Value::Integer(5))
  );
  assert_idempotent(&document);

  // Removing an anchor that is still referenced is refused and changes
  // nothing.
  let mut document = assert_round_trip(source);
  let error = document
    .apply(&[ConfigEdit::remove(ConfigPath::key("defaults"))])
    .expect_err("the alias still references the anchor");
  assert_eq!(error.code(), "invalid_edit", "{error:?}");
  assert_eq!(document.render(), source);
}

#[test]
fn tags_are_preserved_untouched_and_unsupported_in_the_generic_projection() {
  let source = TAGS;
  let document = assert_round_trip(source);
  assert_eq!(
    document.read(&ConfigPath::key("plain")),
    Ok(Value::Integer(1))
  );
  for (key, expected_tag) in [
    ("local", "!custom"),
    ("core", "tag:yaml.org,2002:str"),
    ("non_specific", "!"),
  ] {
    let error = document
      .read(&ConfigPath::key(key))
      .expect_err("tagged nodes are unsupported in the generic projection");
    assert_eq!(error.code(), "unsupported", "{key}: {error}");
    let tag = document
      .document()
      .get(key)
      .expect("tagged node is present in the native document")
      .tag()
      .expect("tag reads")
      .expect("tag is present");
    assert_eq!(tag.to_string(), expected_tag, "{key}");
  }

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(ConfigPath::key("plain"), Value::Integer(2))])
    .expect("edit the untagged sibling");
  assert_eq!(
    document.render(),
    "# tagged values\nplain: 2\nlocal: !custom value\ncore: !!str 12\nnon_specific: ! 1\n"
  );
  assert_untouched(
    &document.render(),
    "# tagged values\nplain: ",
    "local: !custom value\ncore: !!str 12\nnon_specific: ! 1\n",
  );
  assert_idempotent(&document);

  // A tag that still describes the new value stays.
  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::key("local"),
      Value::String("other".into()),
    )])
    .expect("edit the locally tagged string");
  assert_eq!(
    document.render(),
    "# tagged values\nplain: 1\nlocal: !custom other\ncore: !!str 12\nnon_specific: ! 1\n"
  );
  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::key("core"),
      Value::String("other".into()),
    )])
    .expect("edit the core-tagged string");
  assert_eq!(
    document.render(),
    "# tagged values\nplain: 1\nlocal: !custom value\ncore: !!str other\nnon_specific: ! 1\n"
  );

  // A tag that cannot describe the new value is dropped.
  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(ConfigPath::key("local"), Value::Integer(2))])
    .expect("edit the locally tagged value");
  assert_eq!(
    document.render(),
    "# tagged values\nplain: 1\nlocal: 2\ncore: !!str 12\nnon_specific: ! 1\n"
  );
  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(ConfigPath::key("core"), Value::Integer(3))])
    .expect("edit the core-tagged value");
  assert_eq!(
    document.render(),
    "# tagged values\nplain: 1\nlocal: !custom value\ncore: 3\nnon_specific: ! 1\n"
  );

  // Tagged collections are preserved for child edits and insertions.
  let tagged_map = "m: !custom {a: 1}\n";
  let mut document = assert_round_trip(tagged_map);
  let error = document
    .read(&ConfigPath::key("m"))
    .expect_err("tagged collections are unsupported in the generic projection");
  assert_eq!(error.code(), "unsupported");
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::keys(["m", "a"]),
      Value::Integer(2),
    )])
    .expect("edit a child of the tagged collection");
  assert_eq!(document.render(), "m: !custom {a: 2}\n");
  let mut document = assert_round_trip(tagged_map);
  document
    .apply(&[ConfigEdit::insert(
      ConfigPath::keys(["m", "b"]),
      Value::Integer(2),
    )])
    .expect("insert into the tagged collection");
  assert_eq!(document.render(), "m: !custom {a: 1, b: 2}\n");
}

#[test]
fn merge_keys_are_not_merged_and_report_unsupported() {
  let source = MERGE_KEYS;
  let document = assert_round_trip(source);
  assert_eq!(
    document.read(&ConfigPath::key("base")),
    Ok(Value::Mapping(Mapping::from_pairs([(
      "host",
      Value::String("localhost".into())
    )])))
  );
  let error = document
    .read(&ConfigPath::key("merged"))
    .expect_err("merge keys are unsupported in the generic projection");
  assert_eq!(error.code(), "unsupported");
  let error = document
    .read(&ConfigPath::empty())
    .expect_err("the root projection sees the merge key");
  assert_eq!(error.code(), "unsupported");
  assert_eq!(
    document.read(&ConfigPath::keys(["merged", "port"])),
    Ok(Value::Integer(8080))
  );

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::keys(["merged", "port"]),
      Value::Integer(9090),
    )])
    .expect("edit an ordinary sibling of the merge key");
  assert_eq!(
    document.render(),
    "# merge key\nbase: &base\n  host: localhost\nmerged:\n  <<: *base\n  port: 9090\n"
  );
  assert_untouched(
    &document.render(),
    "# merge key\nbase: &base\n  host: localhost\nmerged:\n  <<: *base\n",
    "  port: 9090\n",
  );
  assert_idempotent(&document);

  let mut document = assert_round_trip(source);
  let error = document
    .apply(&[ConfigEdit::insert(
      ConfigPath::keys(["merged", "<<"]),
      Value::Integer(1),
    )])
    .expect_err("writing a merge key is unsupported");
  assert_eq!(error.code(), "unsupported");
  assert_eq!(document.render(), source);
  let error = document
    .apply(&[ConfigEdit::remove(ConfigPath::keys(["merged", "<<"]))])
    .expect_err("removing a merge key is unsupported");
  assert_eq!(error.code(), "unsupported");
  assert_eq!(document.render(), source);
}

#[test]
fn flow_collections_keep_their_style_and_edit_exactly() {
  let source = FLOW;
  let document = assert_round_trip(source);
  assert_eq!(
    document.read(&ConfigPath::key("sequence")),
    Ok(Value::Sequence(vec![
      Value::Integer(1),
      Value::Integer(2),
      Value::Integer(3)
    ]))
  );
  assert_eq!(
    document.read(&ConfigPath::key("mapping")),
    Ok(Value::Mapping(Mapping::from_pairs([
      ("a", Value::Integer(1)),
      ("b", Value::Integer(2)),
    ])))
  );
  assert_eq!(
    document.read(
      &ConfigPath::keys(["nested", "list"])
        .then_index(1)
        .then_key("k")
    ),
    Ok(Value::String("v".into()))
  );
  assert_eq!(
    document.read(&ConfigPath::key("empty_sequence")),
    Ok(Value::Sequence(Vec::new()))
  );
  assert_eq!(
    document.read(&ConfigPath::key("empty_mapping")),
    Ok(Value::Mapping(Mapping::new()))
  );

  let mut document = assert_round_trip(source);
  document
    .apply(&[
      ConfigEdit::set(
        ConfigPath::keys(["sequence"]).then_index(1),
        Value::Integer(9),
      ),
      ConfigEdit::append(ConfigPath::key("sequence"), Value::Integer(4)),
      ConfigEdit::insert(ConfigPath::key("sequence").then_index(0), Value::Integer(0)),
      ConfigEdit::remove(ConfigPath::keys(["sequence"]).then_index(1)),
    ])
    .expect("flow sequence edits");
  assert_eq!(
    document.render(),
    "# flow collections\nsequence: [0, 9, 3, 4]  # keep\nmapping: {a: 1, b: 2}\nnested: {list: [1, {k: v}], name: x}\nempty_sequence: []\nempty_mapping: {}\n"
  );
  assert_untouched(
    &document.render(),
    "# flow collections\n",
    "  # keep\nmapping: {a: 1, b: 2}\nnested: {list: [1, {k: v}], name: x}\nempty_sequence: []\nempty_mapping: {}\n",
  );
  assert_idempotent(&document);

  let mut document = assert_round_trip(source);
  document
    .apply(&[
      ConfigEdit::insert(ConfigPath::key("mapping").then_key("c"), Value::Integer(3)),
      ConfigEdit::set(ConfigPath::keys(["mapping", "a"]), Value::Integer(7)),
      ConfigEdit::set(
        ConfigPath::keys(["nested", "list"])
          .then_index(1)
          .then_key("k"),
        Value::String("changed".into()),
      ),
    ])
    .expect("flow mapping edits");
  assert_eq!(
    document.render(),
    "# flow collections\nsequence: [1, 2, 3]  # keep\nmapping: {a: 7, b: 2, c: 3}\nnested: {list: [1, {k: changed}], name: x}\nempty_sequence: []\nempty_mapping: {}\n"
  );
  assert_idempotent(&document);

  let mut document = assert_round_trip(source);
  document
    .apply(&[
      ConfigEdit::append(ConfigPath::key("empty_sequence"), Value::Integer(1)),
      ConfigEdit::insert(ConfigPath::keys(["empty_mapping", "k"]), Value::Integer(1)),
    ])
    .expect("empty flow collection edits");
  assert_eq!(
    document.render(),
    "# flow collections\nsequence: [1, 2, 3]  # keep\nmapping: {a: 1, b: 2}\nnested: {list: [1, {k: v}], name: x}\nempty_sequence: [1]\nempty_mapping: {k: 1}\n"
  );
  assert_idempotent(&document);
}

#[test]
fn directives_are_preserved_and_edits_leave_them_untouched() {
  let source = DIRECTIVES;
  let document = assert_round_trip(source);
  assert_eq!(
    document.read(&ConfigPath::key("plain")),
    Ok(Value::Integer(1))
  );
  let error = document
    .read(&ConfigPath::key("tagged"))
    .expect_err("tagged nodes are unsupported in the generic projection");
  assert_eq!(error.code(), "unsupported");
  assert!(
    error
      .to_string()
      .contains("tag:example.com,2000:app/widget"),
    "{error}"
  );
  let tag = document
    .document()
    .get("tagged")
    .expect("tagged node is present in the native document")
    .tag()
    .expect("tag reads")
    .expect("tag is present");
  assert_eq!(tag.to_string(), "tag:example.com,2000:app/widget");

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(ConfigPath::key("plain"), Value::Integer(2))])
    .expect("edit the untagged sibling");
  assert_eq!(
    document.render(),
    "%YAML 1.2\n%TAG !e! tag:example.com,2000:app/\n---\ntagged: !e!widget value\nplain: 2\n"
  );
  assert_untouched(
    &document.render(),
    "%YAML 1.2\n%TAG !e! tag:example.com,2000:app/\n---\n",
    "plain: 2\n",
  );
  assert_idempotent(&document);

  // A tag written through a %TAG handle cannot be kept when the value
  // changes meaning, but the directive and its document stay.
  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::key("tagged"),
      Value::String("other".into()),
    )])
    .expect("edit the tagged node");
  assert_eq!(
    document.render(),
    "%YAML 1.2\n%TAG !e! tag:example.com,2000:app/\n---\ntagged: other\nplain: 1\n"
  );
  assert_untouched(
    &document.render(),
    "%YAML 1.2\n%TAG !e! tag:example.com,2000:app/\n---\n",
    "plain: 1\n",
  );
  assert_idempotent(&document);
}

#[test]
fn document_markers_are_preserved_across_edits() {
  let source = DOCUMENT_MARKERS;
  let document = assert_round_trip(source);
  assert_eq!(document.read(&ConfigPath::key("a")), Ok(Value::Integer(1)));

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::set(ConfigPath::key("a"), Value::Integer(2))])
    .expect("set a");
  assert_eq!(
    document.render(),
    "---\n# document body\na: 2  # inline\n...\n"
  );
  assert_untouched(
    &document.render(),
    "---\n# document body\n",
    "  # inline\n...\n",
  );
  assert_idempotent(&document);

  let mut document = assert_round_trip(source);
  document
    .apply(&[ConfigEdit::insert(ConfigPath::key("b"), Value::Integer(2))])
    .expect("insert b");
  assert_eq!(
    document.render(),
    "---\n# document body\na: 1  # inline\nb: 2\n...\n"
  );
  assert_untouched(
    &document.render(),
    "---\n# document body\n",
    "  # inline\nb: 2\n...\n",
  );
  assert_idempotent(&document);
}

#[test]
fn multi_document_stream_fixture_round_trips_and_edits_by_document() {
  let source = STREAM;
  let mut stream = YamlStream::parse(source).expect("stream fixture is valid YAML");
  assert_eq!(stream.len(), 2);
  assert_eq!(stream.render(), source);
  assert_eq!(
    stream.document(0).expect("first document").to_string(),
    "# stream header\n%YAML 1.2\n---\nfirst: 1  # keep\n...\n"
  );
  assert_eq!(
    stream.document(1).expect("second document").to_string(),
    "# between documents\n%TAG !e! tag:example.com,2000:app/\n---\nsecond: !e!widget value\nthird: 3\n# stream footer\n"
  );
  assert_eq!(
    stream.read(0, &ConfigPath::key("first")),
    Ok(Value::Integer(1))
  );
  assert_eq!(
    stream.read(1, &ConfigPath::key("third")),
    Ok(Value::Integer(3))
  );
  let error = stream
    .read(1, &ConfigPath::key("second"))
    .expect_err("tagged nodes are unsupported in the generic projection");
  assert_eq!(error.code(), "unsupported");

  let origin = stream
    .origin(0, &ConfigPath::key("first"))
    .expect("first document origin");
  let span = origin.span.expect("span");
  assert_eq!(&source[span.start..span.end], "1");
  let origin = stream
    .origin(1, &ConfigPath::key("third"))
    .expect("second document origin");
  let span = origin.span.expect("span");
  assert_eq!(&source[span.start..span.end], "3");
  assert!(stream.origin(5, &ConfigPath::key("first")).is_none());

  stream
    .apply(
      0,
      &[ConfigEdit::set(ConfigPath::key("first"), Value::Integer(2))],
    )
    .expect("edit the first document");
  stream
    .apply(
      1,
      &[ConfigEdit::set(ConfigPath::key("third"), Value::Integer(4))],
    )
    .expect("edit the second document");
  assert_eq!(
    stream.render(),
    "# stream header\n%YAML 1.2\n---\nfirst: 2  # keep\n...\n# between documents\n%TAG !e! tag:example.com,2000:app/\n---\nsecond: !e!widget value\nthird: 4\n# stream footer\n"
  );
  assert_untouched(
    &stream.render(),
    "# stream header\n%YAML 1.2\n---\n",
    "# stream footer\n",
  );
  let reparsed = YamlStream::parse(&stream.render()).expect("rendered stream reparses");
  assert_eq!(reparsed.render(), stream.render());
  assert_eq!(reparsed.len(), 2);
  assert_eq!(
    reparsed.read(0, &ConfigPath::key("first")),
    Ok(Value::Integer(2))
  );
  assert_eq!(
    reparsed.read(1, &ConfigPath::key("third")),
    Ok(Value::Integer(4))
  );

  stream
    .apply(
      1,
      &[ConfigEdit::insert(
        ConfigPath::key("added"),
        Value::Bool(true),
      )],
    )
    .expect("insert into the second document");
  assert_eq!(
    stream.render(),
    "# stream header\n%YAML 1.2\n---\nfirst: 2  # keep\n...\n# between documents\n%TAG !e! tag:example.com,2000:app/\n---\nsecond: !e!widget value\nthird: 4\nadded: true\n# stream footer\n"
  );
  assert_untouched(
    &stream.render(),
    "# stream header\n%YAML 1.2\n---\n",
    "# stream footer\n",
  );

  // Editing a tagged node drops the tag when the new value cannot keep it,
  // while the directive and the rest of the stream stay.
  let mut tagged = YamlStream::parse(source).expect("stream fixture is valid YAML");
  tagged
    .apply(
      1,
      &[ConfigEdit::set(
        ConfigPath::key("second"),
        Value::String("other".into()),
      )],
    )
    .expect("edit the tagged node");
  assert_eq!(
    tagged.render(),
    "# stream header\n%YAML 1.2\n---\nfirst: 1  # keep\n...\n# between documents\n%TAG !e! tag:example.com,2000:app/\n---\nsecond: other\nthird: 3\n# stream footer\n"
  );
  assert_untouched(
    &tagged.render(),
    "# stream header\n%YAML 1.2\n---\n",
    "# stream footer\n",
  );
}

#[test]
fn yaml_1_2_core_is_the_default_and_yaml_1_1_booleans_stay_strings() {
  let document = assert_round_trip("a: 1\n");
  let settings = document.document().settings();
  assert_eq!(settings.get_schema(), Schema::Core);
  assert!(!settings.get_yaml11_booleans());
  assert!(!settings.get_merge_keys());
  assert!(!settings.get_legacy_octal());
  assert!(!settings.get_sexagesimal());
  assert!(!settings.get_digit_separators());
  assert!(!settings.get_yaml11_int_forms());
  assert!(!settings.get_honor_version_directive());
  let stream = YamlStream::parse("a: 1\n").expect("valid stream");
  assert_eq!(stream.stream().settings(), settings);

  let source = "words:\n  yes_word: yes\n  no_word: no\n  on_word: on\n  off_word: off\n  y_word: y\n  n_word: n\n  upper_on: ON\n  upper_off: OFF\n  capital_yes: Yes\n  capital_no: No\nbools:\n  true_word: true\n  false_word: false\n  capital_true: True\n  capital_false: False\n  upper_true: TRUE\n  upper_false: FALSE\n";
  let document = assert_round_trip(source);
  for (key, word) in [
    ("yes_word", "yes"),
    ("no_word", "no"),
    ("on_word", "on"),
    ("off_word", "off"),
    ("y_word", "y"),
    ("n_word", "n"),
    ("upper_on", "ON"),
    ("upper_off", "OFF"),
    ("capital_yes", "Yes"),
    ("capital_no", "No"),
  ] {
    assert_eq!(
      document.read(&ConfigPath::keys(["words", key])),
      Ok(Value::String(word.into())),
      "{key} must stay a YAML 1.2 Core string"
    );
  }
  for (key, flag) in [
    ("true_word", true),
    ("false_word", false),
    ("capital_true", true),
    ("capital_false", false),
    ("upper_true", true),
    ("upper_false", false),
  ] {
    assert_eq!(
      document.read(&ConfigPath::keys(["bools", key])),
      Ok(Value::Bool(flag)),
      "{key}"
    );
  }

  // A %YAML 1.1 directive does not switch the reader to YAML 1.1.
  let mut directive = assert_round_trip(YAML11_DIRECTIVE);
  assert_eq!(
    directive.read(&ConfigPath::key("flag")),
    Ok(Value::String("on".into()))
  );
  assert_eq!(
    directive.read(&ConfigPath::key("legacy")),
    Ok(Value::String("yes".into()))
  );
  assert!(!directive.document().settings().get_yaml11_booleans());
  assert!(!directive.document().settings().get_merge_keys());
  assert!(
    !directive
      .document()
      .settings()
      .get_honor_version_directive()
  );
  directive
    .apply(&[ConfigEdit::set(ConfigPath::key("flag"), Value::Bool(true))])
    .expect("set flag");
  assert_eq!(
    directive.render(),
    "%YAML 1.1\n---\nflag: true\nlegacy: yes\n"
  );
  assert_idempotent(&directive);
}

#[test]
fn yaml_1_1_number_forms_are_not_enabled_by_default() {
  let source =
    "binary: 0b1010\nseparator: 1_000\nsexagesimal: 12:30\nsigned_hex: -0x10\nsigned_octal: +0o7\n";
  let document = assert_round_trip(source);
  for (key, text) in [
    ("binary", "0b1010"),
    ("separator", "1_000"),
    ("sexagesimal", "12:30"),
    ("signed_hex", "-0x10"),
    ("signed_octal", "+0o7"),
  ] {
    assert_eq!(
      document.read(&ConfigPath::key(key)),
      Ok(Value::String(text.into())),
      "{key} must stay a YAML 1.2 Core string"
    );
  }

  let core = "hex: 0x1F\noctal: 0o17\ndecimal: 0777\nfloat: 1.5\n";
  let document = assert_round_trip(core);
  assert_eq!(
    document.read(&ConfigPath::key("hex")),
    Ok(Value::Integer(31))
  );
  assert_eq!(
    document.read(&ConfigPath::key("octal")),
    Ok(Value::Integer(15))
  );
  assert_eq!(
    document.read(&ConfigPath::key("decimal")),
    Ok(Value::Integer(777))
  );
  assert_eq!(
    document.read(&ConfigPath::key("float")),
    Ok(Value::Float(1.5))
  );
}

#[test]
fn failed_edits_roll_back_every_change_in_the_transaction() {
  let mut document = assert_round_trip(COMMENTS);
  let error = document
    .apply(&[
      ConfigEdit::set(ConfigPath::key("a"), Value::Integer(10)),
      ConfigEdit::set(ConfigPath::key("b"), Value::Redacted),
    ])
    .expect_err("redacted values cannot be written");
  assert_eq!(error.code(), "unsupported");
  assert_eq!(
    document.render(),
    COMMENTS,
    "no edit in the failed call may commit"
  );

  let mut document = assert_round_trip(COMMENTS);
  let error = document
    .apply(&[
      ConfigEdit::remove(ConfigPath::key("missing")),
      ConfigEdit::set(ConfigPath::key("a"), Value::Integer(10)),
    ])
    .expect_err("the missing path fails the whole transaction");
  assert_eq!(error.code(), "not_found");
  assert_eq!(document.render(), COMMENTS);

  let mut document = assert_round_trip(COMMENTS);
  let error = document
    .apply(&[
      ConfigEdit::set(ConfigPath::key("a"), Value::Integer(10)),
      ConfigEdit::insert(ConfigPath::key("<<"), Value::Integer(1)),
    ])
    .expect_err("a plain merge key cannot be written");
  assert_eq!(error.code(), "unsupported");
  assert_eq!(document.render(), COMMENTS);

  let source = "items:\n  - a\n  - b\n";
  let mut document = assert_round_trip(source);
  let error = document
    .apply(&[
      ConfigEdit::set(
        ConfigPath::keys(["items"]).then_index(0),
        Value::String("changed".into()),
      ),
      ConfigEdit::set(
        ConfigPath::keys(["items"]).then_index(4),
        Value::String("past end".into()),
      ),
    ])
    .expect_err("an out-of-bounds sequence index fails the transaction");
  assert_eq!(error.code(), "invalid_edit");
  assert_eq!(document.render(), source);

  let mut document = assert_round_trip(ANCHORS);
  let error = document
    .apply(&[
      ConfigEdit::set(ConfigPath::keys(["service", "retries"]), Value::Integer(4)),
      ConfigEdit::remove(ConfigPath::key("defaults")),
    ])
    .expect_err("the anchor is still referenced by an alias");
  assert_eq!(error.code(), "invalid_edit");
  assert_eq!(document.render(), ANCHORS);

  let mut document = assert_round_trip(CRLF);
  let error = document
    .apply(&[
      ConfigEdit::set(ConfigPath::key("name"), Value::String("changed".into())),
      ConfigEdit::remove(ConfigPath::key("missing")),
    ])
    .expect_err("a missing path fails the transaction");
  assert_eq!(error.code(), "not_found");
  assert_eq!(document.render(), CRLF);
  assert_crlf(&document.render());

  // A later transaction still commits after a failed one.
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::key("name"),
      Value::String("changed".into()),
    )])
    .expect("later edit");
  assert_eq!(
    document.render(),
    "# crlf header\r\nname: changed  # inline\r\nlist:\r\n  - a\r\n  - b\r\n\r\n# footer\r\n"
  );
  assert_crlf(&document.render());
}

#[test]
fn failed_stream_edits_leave_every_document_unchanged() {
  let mut stream = YamlStream::parse(STREAM).expect("stream fixture is valid YAML");
  let before = stream.render();
  let error = stream
    .apply(
      1,
      &[
        ConfigEdit::set(ConfigPath::key("third"), Value::Integer(4)),
        ConfigEdit::remove(ConfigPath::key("missing")),
      ],
    )
    .expect_err("the missing path fails the whole transaction");
  assert_eq!(error.code(), "not_found");
  assert_eq!(stream.render(), before);

  let error = stream
    .apply(
      9,
      &[ConfigEdit::set(ConfigPath::key("first"), Value::Integer(2))],
    )
    .expect_err("the stream has no such document");
  assert!(matches!(error, ConfigError::InvalidEdit(_)), "{error:?}");
  assert_eq!(stream.render(), before);

  stream
    .apply(
      0,
      &[ConfigEdit::set(ConfigPath::key("first"), Value::Integer(2))],
    )
    .expect("a valid edit commits");
  assert_eq!(
    stream.render(),
    "# stream header\n%YAML 1.2\n---\nfirst: 2  # keep\n...\n# between documents\n%TAG !e! tag:example.com,2000:app/\n---\nsecond: !e!widget value\nthird: 3\n# stream footer\n"
  );

  stream
    .apply(
      1,
      &[ConfigEdit::set(ConfigPath::key("third"), Value::Integer(4))],
    )
    .expect("a second valid edit commits");
  assert_eq!(
    stream.render(),
    "# stream header\n%YAML 1.2\n---\nfirst: 2  # keep\n...\n# between documents\n%TAG !e! tag:example.com,2000:app/\n---\nsecond: !e!widget value\nthird: 4\n# stream footer\n"
  );
  assert_eq!(
    stream.read(0, &ConfigPath::key("first")),
    Ok(Value::Integer(2))
  );
  assert_eq!(
    stream.read(1, &ConfigPath::key("third")),
    Ok(Value::Integer(4))
  );
}
