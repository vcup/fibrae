//! Fixture round-trip, invalid-input, and preservation tests.

#![expect(clippy::expect_used, reason = "tests assert on fixture data")]

use fibrae_config::{ConfigDocument, ConfigEdit, ConfigPath, Value};
use fibrae_kdl::{KdlAddress, KdlConfigDocument};

const FIXTURES: &[(&str, &str)] = &[
  ("comments", include_str!("fixtures/comments.kdl")),
  (
    "block_comments",
    include_str!("fixtures/block_comments.kdl"),
  ),
  ("escape_lines", include_str!("fixtures/escape_lines.kdl")),
  ("blank_lines", include_str!("fixtures/blank_lines.kdl")),
  (
    "trailing_newline",
    include_str!("fixtures/trailing_newline.kdl"),
  ),
  (
    "no_trailing_newline",
    include_str!("fixtures/no_trailing_newline.kdl"),
  ),
  ("crlf", include_str!("fixtures/crlf.kdl")),
  (
    "quoted_identifiers",
    include_str!("fixtures/quoted_identifiers.kdl"),
  ),
  ("nested", include_str!("fixtures/nested.kdl")),
  (
    "properties_and_children",
    include_str!("fixtures/properties_and_children.kdl"),
  ),
  ("scalars", include_str!("fixtures/scalars.kdl")),
  (
    "multiline_block_comment",
    include_str!("fixtures/multiline_block_comment.kdl"),
  ),
  (
    "nested_block_comment",
    include_str!("fixtures/nested_block_comment.kdl"),
  ),
];

#[test]
fn fixtures_round_trip_and_reparse_idempotently() {
  for (name, source) in FIXTURES {
    let document = KdlConfigDocument::parse(source).expect(name);
    assert!(document.is_lossless(), "{name} should be lossless");
    assert_eq!(document.render(), *source, "{name} round trip");
    let reparsed = KdlConfigDocument::parse(&document.render()).expect(name);
    assert_eq!(reparsed.render(), *source, "{name} reparse");
    assert_eq!(
      reparsed.read(&ConfigPath::empty()),
      document.read(&ConfigPath::empty())
    );
  }
}

#[test]
fn crlf_and_trailing_newline_state_are_preserved() {
  let source = include_str!("fixtures/crlf.kdl");
  let mut document = KdlConfigDocument::parse(source).expect("crlf");
  assert!(document.render().contains("\r\n"));
  assert_eq!(document.line_ending(), "\r\n");
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::keys(["server", "port"]),
      Value::Integer(9090),
    )])
    .expect("edit");
  assert_eq!(document.render(), "server {\r\n  port 9090\r\n}\r\n");

  let source = include_str!("fixtures/no_trailing_newline.kdl");
  let document = KdlConfigDocument::parse(source).expect("no trailing newline");
  assert!(!document.render().ends_with('\n'));
  assert_eq!(document.render(), source);
}

#[test]
fn block_comments_and_escape_lines_survive_edits() {
  let source = include_str!("fixtures/block_comments.kdl");
  let mut document = KdlConfigDocument::parse(source).expect("block comments");
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::keys(["server", "port"]),
      Value::Integer(9090),
    )])
    .expect("edit");
  let rendered = document.render();
  assert!(rendered.contains("/* leading block */"), "{rendered}");
  assert!(rendered.contains("/* inline */"), "{rendered}");
  assert!(rendered.contains("/* inside */"), "{rendered}");
  assert!(rendered.contains("port 9090"), "{rendered}");
  let reparsed = KdlConfigDocument::parse(&rendered).expect("reparse");
  assert_eq!(reparsed.render(), rendered);

  let source = include_str!("fixtures/escape_lines.kdl");
  let mut document = KdlConfigDocument::parse(source).expect("escape lines");
  assert_eq!(document.render(), source);
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::keys(["server", "key"]),
      Value::Integer(2),
    )])
    .expect("edit escape line property");
  assert!(
    document.render().contains("server key=\\\n    2 {"),
    "{:?}",
    document.render()
  );
  let reparsed = KdlConfigDocument::parse(&document.render()).expect("reparse");
  assert_eq!(
    reparsed.read(&ConfigPath::keys(["server", "key"])),
    Ok(Value::Integer(2))
  );
}

#[test]
fn comments_and_blank_lines_survive_scalar_and_structural_edits() {
  let source = include_str!("fixtures/comments.kdl");
  let mut document = KdlConfigDocument::parse(source).expect("comments");
  document
    .apply(&[
      ConfigEdit::set(ConfigPath::keys(["server", "port"]), Value::Integer(9090)),
      ConfigEdit::insert(
        ConfigPath::keys(["server", "tls"]),
        Value::String("on".into()),
      ),
    ])
    .expect("edits");
  let rendered = document.render();
  for comment in [
    "// leading comment",
    "// nested comment",
    "// trailing comment",
  ] {
    assert!(rendered.contains(comment), "{rendered}");
  }
  assert!(rendered.contains("port 9090"), "{rendered}");
  assert!(rendered.contains("tls on"), "{rendered}");
  let reparsed = KdlConfigDocument::parse(&rendered).expect("reparse");
  assert_eq!(reparsed.render(), rendered);

  let source = include_str!("fixtures/blank_lines.kdl");
  let mut document = KdlConfigDocument::parse(source).expect("blank lines");
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::keys(["server", "port"]),
      Value::Integer(9090),
    )])
    .expect("edit");
  assert!(
    document
      .render()
      .contains("port 9090\n\n\n  host localhost"),
    "{:?}",
    document.render()
  );
}

#[test]
fn quoted_identifiers_are_addressed_by_value() {
  let document = KdlConfigDocument::parse(include_str!("fixtures/quoted_identifiers.kdl"))
    .expect("quoted identifiers");
  assert_eq!(
    document.read(&ConfigPath::key("node")),
    Ok(Value::String("quoted arg".into()))
  );
  assert_eq!(
    document.read(&ConfigPath::key("quoted node")),
    Ok(Value::Integer(1))
  );
}

#[test]
fn scalar_shapes_are_read_without_loss() {
  let document = KdlConfigDocument::parse(include_str!("fixtures/scalars.kdl")).expect("scalars");
  assert_eq!(
    document.read(&ConfigPath::key("int")),
    Ok(Value::Integer(1))
  );
  assert_eq!(
    document.read(&ConfigPath::key("hex")),
    Ok(Value::Integer(16))
  );
  assert_eq!(
    document.read(&ConfigPath::key("float")),
    Ok(Value::Float(1.5))
  );
  assert_eq!(
    document.read(&ConfigPath::key("boolean")),
    Ok(Value::Bool(true))
  );
  assert_eq!(document.read(&ConfigPath::key("nothing")), Ok(Value::Null));
  assert_eq!(
    document.read(&ConfigPath::key("string")),
    Ok(Value::String("text".into()))
  );
  // Editing a hex value replaces only the value representation; the entry's
  // surrounding formatting and the other nodes are untouched.
  let mut document = document;
  document
    .apply(&[ConfigEdit::set(ConfigPath::key("hex"), Value::Integer(32))])
    .expect("edit hex");
  assert_eq!(
    document.read(&ConfigPath::key("hex")),
    Ok(Value::Integer(32))
  );
  assert!(document.render().contains("int 1"), "{}", document.render());
}

#[test]
fn invalid_input_returns_a_typed_parse_error_and_no_document() {
  for source in [
    include_str!("fixtures/invalid.kdl"),
    include_str!("fixtures/unterminated_block_comment.kdl"),
    "node \"unterminated\n",
    "(type node 1\n",
  ] {
    let error = KdlConfigDocument::parse(source).expect_err("invalid KDL");
    assert_eq!(error.code(), "parse", "{source:?}");
  }
}

#[test]
fn lossy_sources_render_unchanged_and_refuse_edits() {
  for source in [
    "server {\n  port 8080\n} // c\n",
    "(type) node 1\n",
    "server {\n  port 8080\n}   \nother 1\n",
  ] {
    let mut document = KdlConfigDocument::parse(source).expect("parses");
    assert!(!document.is_lossless(), "{source:?}");
    assert_eq!(document.render(), source, "render keeps the original bytes");
    let error = document
      .apply(&[ConfigEdit::set(
        ConfigPath::keys(["server", "port"]),
        Value::Integer(9090),
      )])
      .expect_err("edits are refused");
    assert_eq!(error.code(), "unsupported", "{error:?}");
    assert_eq!(document.render(), source, "the source is untouched");
  }
}

#[test]
fn unsafe_edits_are_refused_and_leave_the_document_unchanged() {
  // Appending a child to a node whose comment sits on its terminator would
  // move the comment to a position the AST cannot render back; the edit is
  // refused instead of losing the comment.
  let source = "server // c\n";
  let mut document = KdlConfigDocument::parse(source).expect("parses");
  let error = document
    .append_child(&ConfigPath::key("server"), "added", &Value::Integer(1))
    .expect_err("lossy append is refused");
  assert_eq!(error.code(), "invalid_edit", "{error:?}");
  assert_eq!(document.render(), source);

  // A raw control character cannot be rendered as a KDL string.
  let mut document = KdlConfigDocument::parse("node 1\n").expect("parses");
  let error = document
    .apply(&[ConfigEdit::set(
      ConfigPath::key("node"),
      Value::String("a\u{0007}b".into()),
    )])
    .expect_err("raw control character is refused");
  assert_eq!(error.code(), "invalid_edit", "{error:?}");
  assert_eq!(document.render(), "node 1\n");

  // A property and a child cannot share a name.
  let mut document =
    KdlConfigDocument::parse("server port=8080 {\n  host localhost\n}\n").expect("parses");
  let error = document
    .apply(&[ConfigEdit::insert(
      ConfigPath::keys(["server", "port"]),
      Value::Integer(9090),
    )])
    .expect_err("duplicate key");
  assert_eq!(error.code(), "invalid_edit", "{error:?}");
  assert_eq!(
    document.render(),
    "server port=8080 {\n  host localhost\n}\n"
  );
}

#[test]
fn typed_addresses_distinguish_nodes_from_properties() {
  // A property and a child can carry the same name. The generic path cannot
  // tell them apart, so the typed address names each explicitly.
  let source = "server port=8080 {\n  port 9090\n  host localhost\n}\n";
  let mut document = KdlConfigDocument::parse(source).expect("parses");
  let property = KdlAddress::property(["server"], "port");
  let child = KdlAddress::node("server").then_node("port");
  assert!(property.is_property());
  assert!(!child.is_property());
  assert_eq!(property.nodes(), ["server"]);
  assert_eq!(property.property_name(), Some("port"));
  assert_eq!(child.property_name(), None);
  assert_eq!(document.read_address(&property), Ok(Value::Integer(8080)));
  assert_eq!(document.read_address(&child), Ok(Value::Integer(9090)));
  assert_eq!(
    property.to_config_path(),
    ConfigPath::keys(["server", "port"])
  );
  assert_eq!(
    ConfigPath::from(child.clone()),
    ConfigPath::keys(["server", "port"])
  );

  // Renaming through a property address touches only the property.
  document
    .rename_address(&property, "bind")
    .expect("rename property");
  assert_eq!(
    document.render(),
    "server bind=8080 {\n  port 9090\n  host localhost\n}\n"
  );
  assert_eq!(
    document.read_address(&child),
    Ok(Value::Integer(9090)),
    "the child is unchanged"
  );

  // Renaming through a node address touches only the child.
  document
    .rename_address(&child, "listener")
    .expect("rename child");
  assert_eq!(
    document.render(),
    "server bind=8080 {\n  listener 9090\n  host localhost\n}\n"
  );

  // Appending through a typed address.
  document
    .append_child_address(&KdlAddress::node("server"), "tls", &Value::Bool(true))
    .expect("append child");
  assert_eq!(
    document.read_address(&KdlAddress::node("server").then_node("tls")),
    Ok(Value::Bool(true))
  );
  // A property address cannot have children.
  let error = document
    .append_child_address(
      &KdlAddress::property(["server"], "bind"),
      "x",
      &Value::Integer(1),
    )
    .expect_err("property parent");
  assert_eq!(error.code(), "invalid_edit", "{error:?}");
  // Origin lookup through a typed address.
  assert!(
    document
      .origin_address(&KdlAddress::property(["server"], "bind"))
      .and_then(|origin| origin.span)
      .is_some()
  );
  let reparsed = KdlConfigDocument::parse(&document.render()).expect("reparse");
  assert_eq!(reparsed.render(), document.render());
}
