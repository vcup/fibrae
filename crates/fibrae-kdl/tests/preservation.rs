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

const NESTED_SOURCE: &str = "// leading comment\n\nserver {\n  // keep this comment\n  port 8080\n\n  tls {\n    cert a\n    key b\n  }\n}\n";

#[test]
fn nested_insert_set_and_remove_are_transactional() {
  let mut document = KdlConfigDocument::parse(NESTED_SOURCE).expect("valid KDL");
  document
    .apply(&[
      ConfigEdit::insert(
        ConfigPath::keys(["server", "tls", "ca"]),
        Value::String("ca.pem".into()),
      ),
      ConfigEdit::set(
        ConfigPath::keys(["server", "tls", "cert"]),
        Value::String("new.pem".into()),
      ),
    ])
    .expect("nested edits apply");
  assert_eq!(
    document.read(&ConfigPath::keys(["server", "tls", "ca"])),
    Ok(Value::String("ca.pem".into()))
  );
  assert_eq!(
    document.read(&ConfigPath::keys(["server", "tls", "cert"])),
    Ok(Value::String("new.pem".into()))
  );
  let rendered = document.render();
  assert!(rendered.contains("// keep this comment"), "{rendered}");
  assert!(rendered.contains("    ca ca.pem"), "{rendered}");
  assert!(rendered.contains("    cert new.pem"), "{rendered}");
  let reparsed = KdlConfigDocument::parse(&rendered).expect("rendered KDL parses");
  assert_eq!(reparsed.render(), rendered);
  assert_eq!(
    reparsed.read(&ConfigPath::keys(["server", "tls", "ca"])),
    Ok(Value::String("ca.pem".into()))
  );
}

#[test]
fn remove_handles_root_child_property_and_deep_paths() {
  let mut document =
    KdlConfigDocument::parse("a 1\nb 2\nserver {\n  port 8080\n  tls {\n    cert a\n  }\n}\n")
      .expect("valid KDL");
  document
    .apply(&[ConfigEdit::remove(ConfigPath::key("b"))])
    .expect("root removal");
  assert_eq!(
    document.read(&ConfigPath::key("b")),
    Err(fibrae_config::ConfigError::NotFound(ConfigPath::key("b")))
  );
  assert!(document.render().contains("a 1"));
  assert!(!document.render().contains("b 2"));

  document
    .apply(&[ConfigEdit::remove(ConfigPath::keys([
      "server", "tls", "cert",
    ]))])
    .expect("deep child removal");
  assert!(!document.render().contains("cert a"));
  assert!(document.render().contains("tls"));

  document
    .apply(&[ConfigEdit::remove(ConfigPath::keys(["server", "tls"]))])
    .expect("child removal");
  assert!(!document.render().contains("tls"));
  assert!(document.render().contains("port 8080"));

  let mut document =
    KdlConfigDocument::parse("server port=8080 {\n  host localhost\n}\n").expect("valid KDL");
  document
    .apply(&[ConfigEdit::remove(ConfigPath::keys(["server", "port"]))])
    .expect("property removal");
  assert_eq!(document.render(), "server {\n  host localhost\n}\n");
  assert_eq!(
    document.read(&ConfigPath::keys(["server", "host"])),
    Ok(Value::String("localhost".into()))
  );
}

#[test]
fn reads_combine_properties_and_children_with_child_paths_in_errors() {
  let document =
    KdlConfigDocument::parse("server port=8080 {\n  host localhost\n  tls {\n    cert a\n  }\n}\n")
      .expect("valid KDL");
  let mapping = document
    .read(&ConfigPath::key("server"))
    .expect("mapping read");
  let Value::Mapping(mapping) = mapping else {
    panic!("server is a mapping");
  };
  assert_eq!(mapping.get("port"), Some(&Value::Integer(8080)));
  assert_eq!(
    mapping.get("host"),
    Some(&Value::String("localhost".into()))
  );
  let tls = mapping.get("tls").expect("tls mapping");
  assert_eq!(
    tls.get(&ConfigPath::key("cert")),
    Ok(&Value::String("a".into()))
  );
  assert_eq!(
    document.read(&ConfigPath::keys(["server", "tls", "cert"])),
    Ok(Value::String("a".into()))
  );

  let broken =
    KdlConfigDocument::parse("server port=8080 {\n  nested 1 2\n}\n").expect("valid KDL");
  let error = broken
    .read(&ConfigPath::key("server"))
    .expect_err("mixed child");
  let message = error.to_string();
  assert!(message.contains("server.nested"), "{message}");
  assert!(message.contains("mixes positional"), "{message}");
}

#[test]
fn nested_origins_cover_the_child_entry() {
  let document =
    KdlConfigDocument::parse("server {\n  tls {\n    cert a\n  }\n}\n").expect("valid KDL");
  let parent = document
    .origin(&ConfigPath::keys(["server", "tls"]))
    .expect("parent origin")
    .span
    .expect("parent span");
  let child = document
    .origin(&ConfigPath::keys(["server", "tls", "cert"]))
    .expect("child origin")
    .span
    .expect("child span");
  assert!(parent.start < child.start, "{parent:?} {child:?}");
  // The node span covers the whole block, including its children.
  assert!(parent.end >= child.end, "{parent:?} {child:?}");
  assert_eq!(
    &"server {\n  tls {\n    cert a\n  }\n}\n"[child.start..child.end],
    "cert a"
  );
}

#[test]
fn rename_renames_nodes_and_properties_and_rejects_conflicts() {
  let source = "server port=8080 {\n  host localhost\n  tls {\n    cert a\n  }\n}\n";
  let mut document = KdlConfigDocument::parse(source).expect("valid KDL");
  document
    .rename(&ConfigPath::keys(["server", "port"]), "bind")
    .expect("property rename");
  document
    .rename(&ConfigPath::keys(["server", "host"]), "hostname")
    .expect("child rename");
  document
    .rename(&ConfigPath::keys(["server"]), "service")
    .expect("root rename");
  let rendered = document.render();
  assert_eq!(
    rendered,
    "service bind=8080 {\n  hostname localhost\n  tls {\n    cert a\n  }\n}\n"
  );
  assert_eq!(
    document.read(&ConfigPath::keys(["service", "bind"])),
    Ok(Value::Integer(8080))
  );

  let original = document.render();
  let conflict = document
    .rename(&ConfigPath::keys(["service", "hostname"]), "tls")
    .expect_err("duplicate sibling");
  assert_eq!(conflict.code(), "invalid_edit");
  assert_eq!(document.render(), original);

  for invalid in ["", "a\nb", "a\u{0007}b"] {
    let error = document
      .rename(&ConfigPath::keys(["service", "hostname"]), invalid)
      .expect_err("invalid name");
    assert_eq!(error.code(), "invalid_edit", "{invalid:?}");
    assert_eq!(document.render(), original);
  }

  // A name with spaces is still a valid KDL quoted identifier and round-trips.
  let before_quoted = document.render();
  document
    .rename(&ConfigPath::keys(["service", "hostname"]), "two words")
    .expect("quoted name");
  assert_ne!(document.render(), before_quoted);
  assert_eq!(
    document.read(&ConfigPath::keys(["service", "two words"])),
    Ok(Value::String("localhost".into()))
  );
  let reparsed = KdlConfigDocument::parse(&document.render()).expect("quoted name reparses");
  assert_eq!(reparsed.render(), document.render());
  let original = document.render();
  let conflict = document
    .rename(&ConfigPath::keys(["service", "two words"]), "tls")
    .expect_err("duplicate sibling after quoted rename");
  assert_eq!(conflict.code(), "invalid_edit");
  assert_eq!(document.render(), original);

  let error = document
    .rename(&ConfigPath::keys(["service", "missing"]), "other")
    .expect_err("missing path");
  assert_eq!(error.code(), "not_found");
  assert_eq!(document.render(), original);
}

#[test]
fn append_child_adds_named_children_transactionally() {
  let source = "server {\n  port 8080\n}\n";
  let mut document = KdlConfigDocument::parse(source).expect("valid KDL");
  document
    .append_child(
      &ConfigPath::key("server"),
      "host",
      &Value::String("localhost".into()),
    )
    .expect("append child");
  assert_eq!(
    document.render(),
    "server {\n  port 8080\n  host localhost\n}\n"
  );
  document
    .append_child(
      &ConfigPath::keys(["server", "tls"]),
      "cert",
      &Value::String("a".into()),
    )
    .expect_err("missing parent");
  assert_eq!(
    document.render(),
    "server {\n  port 8080\n  host localhost\n}\n"
  );
  document
    .append_child(
      &ConfigPath::key("server"),
      "host",
      &Value::String("duplicate".into()),
    )
    .expect_err("duplicate child");
  assert_eq!(
    document.render(),
    "server {\n  port 8080\n  host localhost\n}\n"
  );
  let mut empty = KdlConfigDocument::parse("").expect("valid KDL");
  empty
    .append_child(&ConfigPath::empty(), "root", &Value::Integer(1))
    .expect("root child");
  assert_eq!(empty.render(), "root 1\n");
}

#[test]
fn idempotent_render_and_reparse_after_structural_edits() {
  let mut document =
    KdlConfigDocument::parse("// c\nserver {\n  port 8080\n  tls {\n    cert a\n  }\n}\n")
      .expect("valid KDL");
  document
    .apply(&[
      ConfigEdit::insert(
        ConfigPath::keys(["server", "host"]),
        Value::String("localhost".into()),
      ),
      ConfigEdit::set(ConfigPath::keys(["server", "port"]), Value::Integer(9090)),
      ConfigEdit::remove(ConfigPath::keys(["server", "tls", "cert"])),
    ])
    .expect("edits");
  document
    .rename(&ConfigPath::keys(["server", "host"]), "hostname")
    .expect("rename");
  document
    .append_child(
      &ConfigPath::keys(["server", "tls"]),
      "ca",
      &Value::String("ca.pem".into()),
    )
    .expect("append");
  let rendered = document.render();
  let reparsed = KdlConfigDocument::parse(&rendered).expect("rendered KDL parses");
  assert_eq!(reparsed.render(), rendered);
  assert_eq!(
    reparsed.read(&ConfigPath::keys(["server", "hostname"])),
    Ok(Value::String("localhost".into()))
  );
  assert_eq!(
    reparsed.read(&ConfigPath::keys(["server", "tls", "ca"])),
    Ok(Value::String("ca.pem".into()))
  );
  assert!(
    reparsed
      .read(&ConfigPath::keys(["server", "tls", "cert"]))
      .is_err()
  );
}
