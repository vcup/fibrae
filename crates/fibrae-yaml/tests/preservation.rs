//! Lossless YAML round-trip and edit-preservation tests.

#![expect(
  clippy::expect_used,
  reason = "tests and examples assert on fixture data"
)]

use fibrae_config::{
  ConfigBinding, ConfigDocument, ConfigEdit, ConfigError, ConfigPath, ConfigStore, Mapping, Value,
};
use fibrae_yaml::{YamlConfigDocument, YamlConfigStore, YamlDocument, YamlStream, YamlStreamStore};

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
#[test]
fn nested_edits_and_keys_with_dots_and_brackets_use_path_objects() {
  let source = "# top\n\"a.b\": 1\nouter:\n  \"x[0]\": 2\n  keep: true  # stays\n";
  let mut document = YamlConfigDocument::parse(source).expect("valid YAML");
  assert_eq!(
    document.read(&ConfigPath::key("a.b")),
    Ok(Value::Integer(1))
  );
  assert_eq!(
    document.read(&ConfigPath::keys(["outer", "x[0]"])),
    Ok(Value::Integer(2))
  );
  document
    .apply(&[
      ConfigEdit::set(ConfigPath::key("a.b"), Value::Integer(10)),
      ConfigEdit::insert(
        ConfigPath::keys(["outer", "new.key"]),
        Value::String("added".into()),
      ),
      ConfigEdit::remove(ConfigPath::keys(["outer", "x[0]"])),
    ])
    .expect("edits apply");
  assert_eq!(
    document.read(&ConfigPath::key("a.b")),
    Ok(Value::Integer(10))
  );
  assert_eq!(
    document.read(&ConfigPath::keys(["outer", "new.key"])),
    Ok(Value::String("added".into()))
  );
  assert!(matches!(
    document.read(&ConfigPath::keys(["outer", "x[0]"])),
    Err(ConfigError::NotFound(_))
  ));
  let rendered = document.render();
  assert!(rendered.starts_with("# top\n"), "{rendered:?}");
  assert!(rendered.contains("keep: true  # stays"), "{rendered:?}");
  assert_eq!(
    YamlConfigDocument::parse(&rendered)
      .expect("rendered YAML reparses")
      .render(),
    rendered
  );
}

#[test]
fn deeply_nested_insert_set_and_remove_preserve_surrounding_layout() {
  let source = "# top\na:\n  b:\n    c: 1\n    keep: true  # stays\n";
  let mut document = YamlConfigDocument::parse(source).expect("valid YAML");
  document
    .apply(&[
      ConfigEdit::set(ConfigPath::keys(["a", "b", "c"]), Value::Integer(2)),
      ConfigEdit::insert(
        ConfigPath::keys(["a", "b", "d"]),
        Value::String("added".into()),
      ),
    ])
    .expect("nested edits apply");
  assert_eq!(
    document.render(),
    "# top\na:\n  b:\n    c: 2\n    keep: true  # stays\n    d: added\n"
  );
  document
    .apply(&[ConfigEdit::remove(ConfigPath::keys(["a", "b", "c"]))])
    .expect("nested remove applies");
  assert_eq!(
    document.render(),
    "# top\na:\n  b:\n    keep: true  # stays\n    d: added\n"
  );
  assert_eq!(
    document.read(&ConfigPath::keys(["a", "b", "d"])),
    Ok(Value::String("added".into()))
  );
}

#[test]
fn sequence_append_insert_and_remove_work_at_root_and_nested_paths() {
  let mut root = YamlConfigDocument::parse("- a\n- b\n").expect("valid YAML");
  root
    .apply(&[ConfigEdit::append(
      ConfigPath::empty(),
      Value::String("c".into()),
    )])
    .expect("root append applies");
  assert_eq!(root.render(), "- a\n- b\n- c\n");
  root
    .apply(&[ConfigEdit::remove(ConfigPath::index(1))])
    .expect("root remove applies");
  assert_eq!(root.render(), "- a\n- c\n");

  let mut nested = YamlConfigDocument::parse("tags:\n  - a\n  - b\n").expect("valid YAML");
  nested
    .apply(&[
      ConfigEdit::append(ConfigPath::key("tags"), Value::String("c".into())),
      ConfigEdit::insert(
        ConfigPath::keys(["tags"]).then_index(1),
        Value::String("x".into()),
      ),
      ConfigEdit::remove(ConfigPath::keys(["tags"]).then_index(0)),
    ])
    .expect("nested sequence edits apply");
  assert_eq!(nested.render(), "tags:\n  - x\n  - b\n  - c\n");

  let mut stream = YamlStream::parse("- a\n---\nitems:\n  - x\n").expect("valid stream");
  stream
    .apply(
      0,
      &[ConfigEdit::append(
        ConfigPath::empty(),
        Value::String("b".into()),
      )],
    )
    .expect("root sequence append applies to a stream document");
  assert_eq!(stream.render(), "- a\n- b\n---\nitems:\n  - x\n");
}

#[test]
fn set_replaces_existing_sequence_items_and_rejects_out_of_bounds_indices() {
  let source = "tags:\n  - a\n  - b\n";
  let mut document = YamlConfigDocument::parse(source).expect("valid YAML");
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::keys(["tags"]).then_index(0),
      Value::String("z".into()),
    )])
    .expect("sequence set applies");
  assert_eq!(document.render(), "tags:\n  - z\n  - b\n");
  let rendered = document.render();
  let error = document
    .apply(&[ConfigEdit::set(
      ConfigPath::keys(["tags"]).then_index(2),
      Value::String("past end".into()),
    )])
    .expect_err("out of bounds set is rejected");
  assert!(matches!(error, ConfigError::InvalidEdit(_)), "{error:?}");
  assert_eq!(document.render(), rendered);
}

#[test]
fn failed_edits_are_transactional_for_inserts_and_appends() {
  let source = "a:\n  b: 1\nitems:\n  - x\n";
  let mut document = YamlConfigDocument::parse(source).expect("valid YAML");
  let error = document
    .apply(&[
      ConfigEdit::set(ConfigPath::keys(["a", "b"]), Value::Integer(2)),
      ConfigEdit::insert(ConfigPath::keys(["a", "b"]), Value::Integer(3)),
    ])
    .expect_err("inserting an existing key is rejected");
  assert!(matches!(error, ConfigError::InvalidEdit(_)), "{error:?}");
  assert_eq!(document.render(), source);
  let error = document
    .apply(&[ConfigEdit::append(ConfigPath::key("a"), Value::Integer(1))])
    .expect_err("appending to a mapping is rejected");
  assert!(matches!(error, ConfigError::InvalidEdit(_)), "{error:?}");
  assert_eq!(document.render(), source);
}

#[test]
fn explicit_tags_report_unsupported_in_the_generic_projection() {
  let source = "plain: 1\ntagged: !custom value\nstr_tag: !!str 12\nseq_tag: !custom [1, 2]\nmap_tag: !!map {x: 1}\n";
  let document = YamlConfigDocument::parse(source).expect("valid YAML");
  assert_eq!(
    document.read(&ConfigPath::key("plain")),
    Ok(Value::Integer(1))
  );
  for key in ["tagged", "str_tag", "seq_tag", "map_tag"] {
    let error = document
      .read(&ConfigPath::key(key))
      .expect_err("tagged nodes are unsupported");
    assert_eq!(error.code(), "unsupported", "{key}: {error}");
  }
  let error = document
    .read(&ConfigPath::empty())
    .expect_err("the root projection sees the tags");
  assert_eq!(error.code(), "unsupported");
  assert_eq!(document.render(), source);
  let tag = document
    .document()
    .get("tagged")
    .expect("tagged node is present in the native document")
    .tag()
    .expect("tag reads");
  assert_eq!(tag.map(|tag| tag.to_string()), Some("!custom".to_owned()));
}

#[test]
fn merge_keys_report_unsupported_but_quoted_merge_keys_read() {
  let source = "base: &base\n  x: 1\nmerged:\n  <<: *base\n  y: 2\n";
  let document = YamlConfigDocument::parse(source).expect("valid YAML");
  let error = document
    .read(&ConfigPath::key("merged"))
    .expect_err("merge keys are unsupported");
  assert_eq!(error.code(), "unsupported");
  let error = document
    .read(&ConfigPath::empty())
    .expect_err("the root projection sees the merge key");
  assert_eq!(error.code(), "unsupported");
  assert_eq!(
    document.read(&ConfigPath::key("base")),
    Ok(Value::Mapping(Mapping::from_pairs([(
      "x",
      Value::Integer(1)
    )])))
  );
  assert_eq!(document.render(), source);

  let quoted = YamlConfigDocument::parse("'<<': 1\n").expect("valid YAML");
  assert_eq!(
    quoted.read(&ConfigPath::empty()),
    Ok(Value::Mapping(Mapping::from_pairs([(
      "<<",
      Value::Integer(1)
    )])))
  );

  let mut target = YamlConfigDocument::parse("a: 1\n").expect("valid YAML");
  for edit in [
    ConfigEdit::insert(ConfigPath::key("<<"), Value::Integer(2)),
    ConfigEdit::set(ConfigPath::key("<<"), Value::Integer(2)),
    ConfigEdit::set(
      ConfigPath::empty(),
      Value::Mapping(Mapping::from_pairs([("<<", Value::Integer(2))])),
    ),
  ] {
    let error = target
      .apply(&[edit])
      .expect_err("writing a merge key is unsupported");
    assert_eq!(error.code(), "unsupported", "{error:?}");
  }
  assert_eq!(target.render(), "a: 1\n");

  // Removing a merge key is refused rather than dropping the merge; removing
  // a missing key remains a plain not-found error.
  let mut with_merge = YamlConfigDocument::parse(source).expect("valid YAML");
  let error = with_merge
    .apply(&[ConfigEdit::remove(ConfigPath::keys(["merged", "<<"]))])
    .expect_err("removing a merge key is unsupported");
  assert_eq!(error.code(), "unsupported");
  assert_eq!(with_merge.render(), source);
  let error = target
    .apply(&[ConfigEdit::remove(ConfigPath::key("<<"))])
    .expect_err("missing key");
  assert_eq!(error.code(), "not_found");
  assert_eq!(target.render(), "a: 1\n");
}

#[test]
fn non_string_keys_report_unsupported() {
  for source in ["1: one\n", "true: yes\n", "~: null\n", "[a, b]: 1\n"] {
    let document = YamlConfigDocument::parse(source).expect("valid YAML");
    let error = document
      .read(&ConfigPath::empty())
      .expect_err("non-string keys are unsupported");
    assert_eq!(error.code(), "unsupported", "{source:?}: {error}");
    assert_eq!(document.render(), source);
  }
}

#[test]
fn anchored_mappings_read_and_edit_without_losing_the_anchor_or_alias() {
  let source = "base: &base  # shared\n  host: localhost\n  port: 8080\ncopy: *base\n";
  let mut document = YamlConfigDocument::parse(source).expect("valid YAML");
  assert_eq!(
    document.read(&ConfigPath::keys(["copy", "port"])),
    Ok(Value::Integer(8080))
  );
  assert_eq!(
    document.read(&ConfigPath::keys(["base", "host"])),
    Ok(Value::String("localhost".into()))
  );
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::keys(["base", "port"]),
      Value::Integer(9090),
    )])
    .expect("edit through the anchored mapping applies");
  assert_eq!(
    document.read(&ConfigPath::keys(["copy", "port"])),
    Ok(Value::Integer(9090))
  );
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::keys(["copy", "host"]),
      Value::String("remote".into()),
    )])
    .expect("edit through the alias applies to the anchored mapping");
  assert_eq!(
    document.read(&ConfigPath::keys(["base", "host"])),
    Ok(Value::String("remote".into()))
  );
  let rendered = document.render();
  assert!(rendered.contains("base: &base  # shared\n"), "{rendered:?}");
  assert!(rendered.contains("copy: *base\n"), "{rendered:?}");
  assert_eq!(
    YamlConfigDocument::parse(&rendered)
      .expect("rendered YAML reparses")
      .render(),
    rendered
  );
}

#[test]
fn set_root_replaces_the_value_and_keeps_the_document_header_and_footer() {
  let source = "# header\n\nold: 1\n# footer\n";
  let mut document = YamlConfigDocument::parse(source).expect("valid YAML");
  let value = Value::Mapping(Mapping::from_pairs([("new", Value::Integer(2))]));
  document
    .apply(&[ConfigEdit::set(ConfigPath::empty(), value.clone())])
    .expect("set root applies");
  assert_eq!(document.render(), "# header\n\nnew: 2\n# footer\n");
  assert_eq!(document.read(&ConfigPath::empty()), Ok(value));

  let mut empty = YamlConfigDocument::parse("").expect("empty document");
  empty
    .apply(&[ConfigEdit::set(ConfigPath::empty(), Value::Integer(1))])
    .expect("set root on an empty document applies");
  assert_eq!(empty.render(), "1\n");
}

#[test]
fn origins_report_source_spans_for_nested_paths_and_stream_documents() {
  let source = "# leading\nservers:\n  - host: a\n    port: 8080  # public\n";
  let document = YamlConfigDocument::parse(source).expect("valid YAML");
  let origin = document
    .origin(&ConfigPath::keys(["servers"]).then_index(0).then_key("port"))
    .expect("nested origin");
  assert_eq!(origin.source, None);
  let span = origin.span.expect("span");
  assert_eq!(&source[span.start..span.end], "8080");
  assert!(document.origin(&ConfigPath::key("missing")).is_none());

  let stream_source = "first: 1\n---\nsecond: 2  # kept\n";
  let stream = YamlStream::parse(stream_source).expect("valid stream");
  let origin = stream
    .origin(1, &ConfigPath::key("second"))
    .expect("stream origin");
  assert_eq!(origin.source, None);
  let span = origin.span.expect("span");
  assert_eq!(&stream_source[span.start..span.end], "2");
  assert!(stream.origin(5, &ConfigPath::key("second")).is_none());
}

#[test]
fn renders_are_idempotent_after_edits_and_reparse() {
  let source = "# keep\nname: demo  # inline\nitems:\n  - a\n  - b\n";
  let mut document = YamlConfigDocument::parse(source).expect("valid YAML");
  assert_eq!(document.render(), source);
  document
    .apply(&[ConfigEdit::set(
      ConfigPath::key("name"),
      Value::String("changed".into()),
    )])
    .expect("edit applies");
  let rendered = document.render();
  assert_eq!(document.render(), rendered);
  let reparsed = YamlConfigDocument::parse(&rendered).expect("rendered YAML reparses");
  assert_eq!(reparsed.render(), rendered);
  assert_eq!(
    reparsed.read(&ConfigPath::key("name")),
    Ok(Value::String("changed".into()))
  );
  assert_eq!(
    YamlConfigDocument::parse(source)
      .expect("source reparses")
      .render(),
    source
  );
}

#[test]
fn yaml_document_is_an_alias_for_the_config_document() {
  let mut document: YamlDocument = YamlConfigDocument::parse("a: 1\n").expect("valid YAML");
  document
    .apply(&[ConfigEdit::set(ConfigPath::key("a"), Value::Integer(2))])
    .expect("edit applies");
  assert_eq!(document.render(), "a: 2\n");
}

const STREAM: &str = "%YAML 1.2\n---\nfirst: 1\n...\n---\nsecond: 2  # keep\n";

#[test]
fn streams_round_trip_multi_document_inputs_and_read_by_index() {
  let stream = YamlStream::parse(STREAM).expect("valid stream");
  assert_eq!(stream.len(), 2);
  assert!(!stream.is_empty());
  assert_eq!(stream.render(), STREAM);
  assert_eq!(
    stream.read(0, &ConfigPath::key("first")),
    Ok(Value::Integer(1))
  );
  assert_eq!(
    stream.read(1, &ConfigPath::key("second")),
    Ok(Value::Integer(2))
  );
  assert!(stream.document(2).is_none());
  assert!(matches!(
    stream.read(2, &ConfigPath::key("second")),
    Err(ConfigError::NotFound(_))
  ));
  assert_eq!(
    stream
      .document(0)
      .expect("first document snapshot")
      .to_string(),
    "%YAML 1.2\n---\nfirst: 1\n...\n"
  );
  assert_eq!(stream.stream().to_string(), STREAM);

  let empty = YamlStream::parse("").expect("empty stream");
  assert_eq!(empty.len(), 0);
  assert!(empty.is_empty());
  assert_eq!(empty.render(), "");
  assert!(empty.document(0).is_none());

  let single = YamlStream::parse("a: 1\n").expect("single document stream");
  assert_eq!(single.len(), 1);
  assert_eq!(single.read(0, &ConfigPath::key("a")), Ok(Value::Integer(1)));
}

#[test]
fn editing_a_later_stream_document_preserves_separators_and_directives() {
  let mut stream = YamlStream::parse(STREAM).expect("valid stream");
  stream
    .apply(
      1,
      &[ConfigEdit::set(
        ConfigPath::key("second"),
        Value::Integer(3),
      )],
    )
    .expect("edit applies to the second document");
  assert_eq!(
    stream.render(),
    "%YAML 1.2\n---\nfirst: 1\n...\n---\nsecond: 3  # keep\n"
  );
  assert_eq!(
    stream.read(0, &ConfigPath::key("first")),
    Ok(Value::Integer(1))
  );
  assert_eq!(
    stream.read(1, &ConfigPath::key("second")),
    Ok(Value::Integer(3))
  );
  stream
    .apply(
      1,
      &[ConfigEdit::insert(
        ConfigPath::key("added"),
        Value::Bool(true),
      )],
    )
    .expect("insert applies to the second document");
  assert_eq!(
    stream.render(),
    "%YAML 1.2\n---\nfirst: 1\n...\n---\nsecond: 3  # keep\nadded: true\n"
  );

  let mut sequence = YamlStream::parse("a: 1\n---\nitems:\n  - x\n").expect("valid stream");
  sequence
    .apply(
      1,
      &[ConfigEdit::append(
        ConfigPath::key("items"),
        Value::String("y".into()),
      )],
    )
    .expect("append applies to a nested sequence");
  assert_eq!(sequence.render(), "a: 1\n---\nitems:\n  - x\n  - y\n");
}

#[test]
fn stream_failed_edits_leave_every_document_unchanged() {
  let mut stream = YamlStream::parse("a: 1\n---\nitems:\n  - x\n").expect("valid stream");
  let before = stream.render();
  let error = stream
    .apply(
      1,
      &[
        ConfigEdit::append(ConfigPath::key("items"), Value::String("y".into())),
        ConfigEdit::remove(ConfigPath::key("missing")),
      ],
    )
    .expect_err("missing path rejects the whole transaction");
  assert_eq!(error.code(), "not_found");
  assert_eq!(stream.render(), before);
  let error = stream
    .apply(
      5,
      &[ConfigEdit::set(ConfigPath::key("a"), Value::Integer(2))],
    )
    .expect_err("missing document is rejected");
  assert!(matches!(error, ConfigError::InvalidEdit(_)), "{error:?}");
  assert_eq!(stream.render(), before);
  let error = stream
    .apply(
      0,
      &[ConfigEdit::append(ConfigPath::key("a"), Value::Integer(2))],
    )
    .expect_err("appending to a mapping is rejected");
  assert!(matches!(error, ConfigError::InvalidEdit(_)), "{error:?}");
  assert_eq!(stream.render(), before);
}

#[test]
fn stream_store_round_trips_multi_document_files_atomically() {
  let directory = tempfile::tempdir().expect("tempdir");
  let store = YamlStreamStore::new(directory.path());
  let binding = ConfigBinding::new("stream");
  let path = store.path(&binding);
  assert_eq!(path, directory.path().join("stream.yaml"));
  let missing = store.open_stream(&binding).expect("open missing");
  assert!(missing.is_empty());

  std::fs::write(&path, STREAM).expect("write fixture");
  let mut stream = store.open_stream(&binding).expect("open");
  assert_eq!(stream.render(), STREAM);
  let origin = stream
    .origin(1, &ConfigPath::key("second"))
    .expect("stream origin");
  assert_eq!(origin.source, Some(path.display().to_string()));
  let span = origin.span.expect("span");
  assert_eq!(&STREAM[span.start..span.end], "2");
  stream
    .apply(
      1,
      &[ConfigEdit::set(
        ConfigPath::key("second"),
        Value::Integer(3),
      )],
    )
    .expect("edit applies");
  store.save_stream(&binding, &stream).expect("save");
  let saved = std::fs::read_to_string(&path).expect("read saved");
  assert_eq!(
    saved,
    "%YAML 1.2\n---\nfirst: 1\n...\n---\nsecond: 3  # keep\n"
  );
  assert_eq!(store.open_stream(&binding).expect("reopen").render(), saved);
  let entries: Vec<_> = std::fs::read_dir(directory.path())
    .expect("read directory")
    .map(|entry| {
      entry
        .expect("entry")
        .file_name()
        .to_string_lossy()
        .into_owned()
    })
    .collect();
  assert_eq!(entries, vec!["stream.yaml".to_owned()]);
}
