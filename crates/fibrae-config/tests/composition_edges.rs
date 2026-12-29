//! Composition and edit behavior through serde, public vocabulary, and
//! edge-case behavior shared with the KDL adapter.

#![expect(clippy::expect_used, reason = "tests assert on fixture data")]

use std::path::PathBuf;

use fibrae_config::{
  AdditionalFields, ChangeKind, ConfigError, ConfigPath, EditChange, EditTarget, FieldAssignment,
  FieldPlacement, FieldSchema, IncludeSite, Mapping, NodeKind, ParsedNode, ParsedProperty,
  PluginId, PluginRegistration, PluginRegistry, PluginSchema, RawEdit, ResolvedEditTarget,
  SecretEdit, SemanticDiff, SourceFile, SourceSet, Span, StructuredEdit, Value, ValueSchema,
  compose, compose_with_diagnostics,
};

const FILE_A: &str = "/etc/fibrae/a.kdl";
const FILE_B: &str = "/etc/fibrae/b.kdl";

fn id(text: &str) -> PluginId {
  PluginId::parse(text).expect("valid plugin ID")
}

fn string_schema() -> ValueSchema {
  ValueSchema::String {
    min_len: None,
    max_len: None,
  }
}

fn string_field(name: &str, default: &str) -> FieldSchema {
  FieldSchema::new(name, string_schema()).with_default(Value::String(default.into()))
}

fn int_field(name: &str, default: i64) -> FieldSchema {
  FieldSchema::new(
    name,
    ValueSchema::Integer {
      min: None,
      max: None,
    },
  )
  .with_default(Value::Integer(default))
}

fn bool_field(name: &str, default: bool) -> FieldSchema {
  FieldSchema::new(name, ValueSchema::Bool).with_default(Value::Bool(default))
}

fn mapping_field(
  name: &str,
  fields: Vec<FieldSchema>,
  additional: AdditionalFields,
  default: Value,
) -> FieldSchema {
  FieldSchema::new(name, ValueSchema::Mapping { fields, additional })
    .with_default(default)
    .child_only()
}

fn registration(id_text: &str, kind: NodeKind, schema: Option<PluginSchema>) -> PluginRegistration {
  PluginRegistration {
    id: id(id_text),
    node_kind: Some(kind),
    schema,
    dependencies: Vec::new(),
    conflicts: Vec::new(),
  }
}

fn webui_schema() -> PluginSchema {
  PluginSchema::new(
    vec![bool_field("enabled", true), int_field("port", 8080)],
    AdditionalFields::Deny,
  )
}

fn webui_registry() -> PluginRegistry {
  PluginRegistry::new([registration(
    "webui",
    NodeKind::Singleton,
    Some(webui_schema()),
  )])
  .expect("valid registry")
}

fn node(path: &[&str], order: usize, file: &str) -> ParsedNode {
  ParsedNode {
    name: path
      .last()
      .copied()
      .expect("node path has a name")
      .to_owned(),
    path: path.iter().map(|segment| (*segment).to_owned()).collect(),
    args: Vec::new(),
    properties: Vec::new(),
    children: Vec::new(),
    file: PathBuf::from(file),
    span: Span {
      start: order * 10,
      end: order * 10 + 5,
    },
    order,
  }
}

fn prop(name: &str, value: Value, file: &str) -> ParsedProperty {
  ParsedProperty {
    name: name.to_owned(),
    value,
    file: PathBuf::from(file),
    span: Span { start: 0, end: 1 },
  }
}

fn with_props(mut node: ParsedNode, properties: Vec<ParsedProperty>) -> ParsedNode {
  node.properties = properties;
  node
}

fn with_children(mut node: ParsedNode, children: Vec<ParsedNode>) -> ParsedNode {
  node.children = children;
  node
}

fn with_args(mut node: ParsedNode, args: Vec<Value>) -> ParsedNode {
  node.args = args;
  node
}

fn source(files: &[(&str, &str)]) -> SourceSet {
  SourceSet {
    roots: vec![PathBuf::from(FILE_A)],
    files: files
      .iter()
      .map(|(path, content)| SourceFile {
        path: PathBuf::from(path),
        content: (*content).to_owned(),
        root_index: 0,
        include_site: None,
      })
      .collect(),
  }
}

#[test]
fn adapter_diagnostics_join_composition_diagnostics_and_errors() {
  let registry = webui_registry();
  let warning = fibrae_config::Diagnostic::warning(
    fibrae_config::codes::CYCLE,
    ConfigPath::empty(),
    "include cycle skipped",
  );
  let composition = compose_with_diagnostics(
    &registry,
    source(&[(FILE_A, "")]),
    Vec::new(),
    vec![warning],
  );
  assert_eq!(composition.diagnostics().len(), 1);
  assert!(!composition.has_errors(), "a warning is not an error");
  let error = fibrae_config::Diagnostic::error(
    fibrae_config::codes::VERSION,
    ConfigPath::empty(),
    "version 1 is required",
  );
  let composition =
    compose_with_diagnostics(&registry, source(&[(FILE_A, "")]), Vec::new(), vec![error]);
  assert!(composition.has_errors());
  let composition = compose(&registry, source(&[(FILE_A, "")]), Vec::new()).with_diagnostics(vec![
    fibrae_config::Diagnostic::warning(fibrae_config::codes::CYCLE, ConfigPath::empty(), "cycle"),
  ]);
  assert_eq!(composition.diagnostics().len(), 1);
}

#[test]
fn include_sites_and_repeated_files_contribute_to_the_source_set_hash() {
  let registry = webui_registry();
  let include_site = fibrae_config::IncludeSite {
    file: PathBuf::from(FILE_A),
    span: Span { start: 4, end: 20 },
    path: "shared.kdl".into(),
  };
  let make = |sites: Vec<Option<fibrae_config::IncludeSite>>| {
    let mut files = vec![SourceFile {
      path: PathBuf::from(FILE_A),
      content: "version 1\n".into(),
      root_index: 0,
      include_site: None,
    }];
    for site in sites {
      files.push(SourceFile {
        path: PathBuf::from("/etc/fibrae/shared.kdl"),
        content: "webui {\n  port 9000\n}\n".into(),
        root_index: 0,
        include_site: site,
      });
    }
    compose(
      &registry,
      SourceSet {
        roots: vec![PathBuf::from(FILE_A)],
        files,
      },
      Vec::new(),
    )
  };
  let once = make(vec![Some(include_site.clone())]);
  let repeated = make(vec![Some(include_site.clone()), Some(include_site.clone())]);
  assert_ne!(once.source_set_hash(), repeated.source_set_hash());
  let moved = make(vec![Some(fibrae_config::IncludeSite {
    file: PathBuf::from(FILE_A),
    span: Span { start: 4, end: 21 },
    path: "shared.kdl".into(),
  })]);
  assert_ne!(once.source_set_hash(), moved.source_set_hash());
  assert!(
    once
      .source_set()
      .contains_file(std::path::Path::new(FILE_A))
  );
  assert_eq!(
    once
      .source_set()
      .file(std::path::Path::new("/etc/fibrae/shared.kdl"))
      .map(|file| file.content.as_str()),
    Some("webui {\n  port 9000\n}\n")
  );
}

#[test]
fn semantic_hash_is_independent_of_include_sites_and_file_paths() {
  let registry = webui_registry();
  let declaration = with_props(
    node(&["webui"], 0, FILE_A),
    vec![prop("port", Value::Integer(9000), FILE_A)],
  );
  let one = compose(
    &registry,
    source(&[(FILE_A, "")]),
    vec![declaration.clone()],
  );
  let other = compose(
    &registry,
    source(&[(FILE_B, "different file")]),
    vec![declaration],
  );
  assert_eq!(one.semantic_hash(), other.semantic_hash());
}

#[test]
fn both_forms_reports_the_child_span_and_property_names_are_checked() {
  let registry = webui_registry();
  let child = ParsedNode {
    args: vec![Value::Integer(9001)],
    span: Span { start: 20, end: 25 },
    ..node(&["port"], 1, FILE_A)
  };
  let declaration = with_children(
    with_props(
      node(&["webui"], 0, FILE_A),
      vec![prop("port", Value::Integer(9000), FILE_A)],
    ),
    vec![child],
  );
  let composition = compose(&registry, source(&[(FILE_A, "")]), vec![declaration]);
  let diagnostic = &composition.diagnostics()[0];
  assert_eq!(diagnostic.code, "both_forms");
  assert_eq!(diagnostic.span, Some(Span { start: 20, end: 25 }));
  assert_eq!(diagnostic.path, ConfigPath::key("port"));
}

#[test]
fn duplicate_property_and_child_fields_are_errors() {
  let registry = PluginRegistry::new([registration(
    "demo",
    NodeKind::Singleton,
    Some(PluginSchema::new(
      vec![string_field("name", "")],
      AdditionalFields::Allow,
    )),
  )])
  .expect("valid registry");
  let duplicate_property = with_props(
    node(&["demo"], 0, FILE_A),
    vec![
      prop("name", Value::String("a".into()), FILE_A),
      prop("name", Value::String("b".into()), FILE_A),
    ],
  );
  let duplicate_child = with_children(
    node(&["demo"], 1, FILE_A),
    vec![
      ParsedNode {
        args: vec![Value::String("a".into())],
        ..node(&["name"], 0, FILE_A)
      },
      ParsedNode {
        args: vec![Value::String("b".into())],
        ..node(&["name"], 0, FILE_A)
      },
    ],
  );
  let composition = compose(
    &registry,
    source(&[(FILE_A, "")]),
    vec![duplicate_property, duplicate_child],
  );
  let codes: Vec<&str> = composition
    .diagnostics()
    .iter()
    .map(|diagnostic| diagnostic.code.as_str())
    .collect();
  assert_eq!(codes, ["field", "field"]);
}

#[test]
fn an_unknown_nested_mapping_key_follows_the_nested_additional_policy() {
  let schema = PluginSchema::new(
    vec![mapping_field(
      "server",
      vec![string_field("host", "localhost")],
      AdditionalFields::Deny,
      Value::Mapping(Mapping::from_pairs([(
        "host",
        Value::String("localhost".into()),
      )])),
    )],
    AdditionalFields::Deny,
  );
  let registry = PluginRegistry::new([registration("demo", NodeKind::Singleton, Some(schema))])
    .expect("valid registry");
  let server = ParsedNode {
    properties: vec![prop("mystery", Value::Integer(1), FILE_A)],
    ..node(&["server"], 0, FILE_A)
  };
  let declaration = with_children(node(&["demo"], 1, FILE_A), vec![server]);
  let composition = compose(&registry, source(&[(FILE_A, "")]), vec![declaration]);
  assert_eq!(composition.diagnostics().len(), 1);
  let diagnostic = &composition.diagnostics()[0];
  assert_eq!(diagnostic.code, "unknown_field");
  assert_eq!(diagnostic.path, ConfigPath::keys(["server", "mystery"]));
  assert_eq!(diagnostic.plugin_id, Some(id("demo")));
}

#[test]
fn empty_dictionary_and_array_have_no_instances_and_no_declarations() {
  let registry = PluginRegistry::new([
    registration(
      "audio.filter.gain",
      NodeKind::Dictionary,
      Some(PluginSchema::new(
        vec![int_field("level", 1)],
        AdditionalFields::Deny,
      )),
    ),
    registration(
      "audio.filter.noise",
      NodeKind::Array,
      Some(PluginSchema::new(
        vec![string_field("label", "")],
        AdditionalFields::Deny,
      )),
    ),
  ])
  .expect("valid registry");
  let composition = compose(&registry, source(&[(FILE_A, "")]), Vec::new());
  assert!(composition.declaration_chains().is_empty());
  assert_eq!(
    composition
      .effective_configuration(&id("audio.filter.gain"), false)
      .expect("dictionary"),
    fibrae_config::EffectiveConfiguration::Dictionary(Vec::new())
  );
  assert_eq!(
    composition
      .effective_configuration(&id("audio.filter.noise"), false)
      .expect("array"),
    fibrae_config::EffectiveConfiguration::Array(Vec::new())
  );
  assert_eq!(
    composition
      .effective_value(&id("audio.filter.gain"), Some("left"), None, false)
      .map_err(|error| error.code()),
    Err("not_found")
  );
  assert_eq!(
    composition
      .effective_value(&id("audio.filter.noise"), None, Some(0), false)
      .map_err(|error| error.code()),
    Err("not_found")
  );
}

#[test]
fn effective_value_selector_errors_are_not_found() {
  let registry = webui_registry();
  let composition = compose(&registry, source(&[(FILE_A, "")]), Vec::new());
  assert_eq!(
    composition
      .effective_value(&id("webui"), Some("x"), None, false)
      .map_err(|error| error.code()),
    Err("not_found")
  );
  assert_eq!(
    composition
      .effective_value(&id("webui"), None, Some(0), false)
      .map_err(|error| error.code()),
    Err("not_found")
  );
  assert!(
    composition
      .effective_value(&id("webui"), None, None, false)
      .is_ok()
  );
}

#[test]
fn dictionary_instances_are_sorted_and_duplicate_instances_chain() {
  let registry = PluginRegistry::new([registration(
    "audio.filter.gain",
    NodeKind::Dictionary,
    Some(PluginSchema::new(
      vec![int_field("level", 1)],
      AdditionalFields::Deny,
    )),
  )])
  .expect("valid registry");
  let composition = compose(
    &registry,
    source(&[(FILE_A, "")]),
    vec![
      with_args(
        with_props(
          node(&["audio", "filter", "gain"], 2, FILE_A),
          vec![prop("level", Value::Integer(2), FILE_A)],
        ),
        vec![Value::String("zeta".into())],
      ),
      with_args(
        node(&["audio", "filter", "gain"], 0, FILE_A),
        vec![Value::String("alpha".into())],
      ),
      with_args(
        with_props(
          node(&["audio", "filter", "gain"], 3, FILE_A),
          vec![prop("level", Value::Integer(3), FILE_A)],
        ),
        vec![Value::String("zeta".into())],
      ),
    ],
  );
  assert!(!composition.has_errors(), "{:?}", composition.diagnostics());
  let fibrae_config::EffectiveConfiguration::Dictionary(instances) = composition
    .effective_configuration(&id("audio.filter.gain"), false)
    .expect("dictionary")
  else {
    panic!("expected dictionary");
  };
  assert_eq!(
    instances
      .iter()
      .map(|item| item.instance.as_str())
      .collect::<Vec<_>>(),
    ["alpha", "zeta"]
  );
  assert_eq!(
    instances[0].value.get(&ConfigPath::key("level")),
    Ok(&Value::Integer(1)),
    "implicit default for the alpha declaration"
  );
  assert_eq!(
    instances[1].value.get(&ConfigPath::key("level")),
    Ok(&Value::Integer(3)),
    "last zeta declaration wins"
  );
}

#[test]
fn a_sequence_of_mappings_encodes_nested_items() {
  let item_schema = ValueSchema::Mapping {
    fields: vec![string_field("name", ""), int_field("weight", 1)],
    additional: AdditionalFields::Deny,
  };
  let schema = PluginSchema::new(
    vec![
      FieldSchema::new(
        "rules",
        ValueSchema::Sequence {
          items: Box::new(item_schema),
          min_len: None,
          max_len: None,
        },
      )
      .with_default(Value::Sequence(Vec::new()))
      .child_only(),
    ],
    AdditionalFields::Deny,
  );
  let registry = PluginRegistry::new([registration("demo", NodeKind::Singleton, Some(schema))])
    .expect("valid registry");
  let rules = ParsedNode {
    children: vec![
      ParsedNode {
        properties: vec![
          prop("name", Value::String("first".into()), FILE_A),
          prop("weight", Value::Integer(2), FILE_A),
        ],
        ..node(&["item"], 0, FILE_A)
      },
      ParsedNode {
        properties: vec![prop("name", Value::String("second".into()), FILE_A)],
        ..node(&["item"], 0, FILE_A)
      },
    ],
    ..node(&["rules"], 0, FILE_A)
  };
  let declaration = with_children(node(&["demo"], 1, FILE_A), vec![rules]);
  let composition = compose(&registry, source(&[(FILE_A, "")]), vec![declaration]);
  assert!(!composition.has_errors(), "{:?}", composition.diagnostics());
  let fibrae_config::EffectiveConfiguration::Singleton(Value::Mapping(mapping)) = composition
    .effective_configuration(&id("demo"), false)
    .expect("singleton")
  else {
    panic!("expected singleton");
  };
  assert_eq!(
    mapping.get("rules"),
    Some(&Value::Sequence(vec![
      Value::Mapping(Mapping::from_pairs([
        ("name", Value::String("first".into())),
        ("weight", Value::Integer(2)),
      ])),
      Value::Mapping(Mapping::from_pairs([
        ("name", Value::String("second".into())),
        ("weight", Value::Integer(1)),
      ])),
    ]))
  );
}

#[test]
fn nested_sequence_items_are_validated_with_indexed_paths() {
  let schema = PluginSchema::new(
    vec![
      FieldSchema::new(
        "rules",
        ValueSchema::Sequence {
          items: Box::new(ValueSchema::Integer {
            min: None,
            max: None,
          }),
          min_len: None,
          max_len: None,
        },
      )
      .with_default(Value::Sequence(Vec::new()))
      .child_only(),
    ],
    AdditionalFields::Deny,
  );
  let registry = PluginRegistry::new([registration("demo", NodeKind::Singleton, Some(schema))])
    .expect("valid registry");
  let rules = ParsedNode {
    children: vec![
      ParsedNode {
        args: vec![Value::Integer(1)],
        ..node(&["item"], 0, FILE_A)
      },
      ParsedNode {
        args: vec![Value::String("bad".into())],
        ..node(&["item"], 1, FILE_A)
      },
    ],
    ..node(&["rules"], 0, FILE_A)
  };
  let declaration = with_children(node(&["demo"], 1, FILE_A), vec![rules]);
  let composition = compose(&registry, source(&[(FILE_A, "")]), vec![declaration]);
  assert_eq!(composition.diagnostics().len(), 1);
  let diagnostic = &composition.diagnostics()[0];
  assert_eq!(diagnostic.code, "type");
  assert_eq!(diagnostic.path, ConfigPath::keys(["rules"]).then_index(1));
  assert_eq!(diagnostic.plugin_id, Some(id("demo")));
  assert_eq!(
    diagnostic.span,
    Some(Span { start: 10, end: 15 }),
    "validation diagnostics carry the declaration span"
  );
}

#[test]
fn a_field_property_and_child_with_unknown_policy_still_detects_both_forms() {
  let schema = PluginSchema::new(vec![string_field("name", "")], AdditionalFields::Allow);
  let registry = PluginRegistry::new([registration("demo", NodeKind::Singleton, Some(schema))])
    .expect("valid registry");
  let declaration = with_children(
    with_props(
      node(&["demo"], 0, FILE_A),
      vec![prop("extra", Value::Integer(1), FILE_A)],
    ),
    vec![ParsedNode {
      args: vec![Value::Integer(2)],
      ..node(&["extra"], 1, FILE_A)
    }],
  );
  let composition = compose(&registry, source(&[(FILE_A, "")]), vec![declaration]);
  assert_eq!(composition.diagnostics().len(), 1);
  assert_eq!(composition.diagnostics()[0].code, "both_forms");
}

#[test]
fn secret_edits_on_nested_secret_fields_use_the_field_mask() {
  let schema = PluginSchema::new(
    vec![mapping_field(
      "credentials",
      vec![
        string_field("user", "anon"),
        string_field("token", "").secret(),
      ],
      AdditionalFields::Deny,
      Value::Mapping(Mapping::from_pairs([
        ("user", Value::String("anon".into())),
        ("token", Value::String(String::new())),
      ])),
    )],
    AdditionalFields::Deny,
  );
  let registry = PluginRegistry::new([registration("api", NodeKind::Singleton, Some(schema))])
    .expect("valid registry");
  let credentials = ParsedNode {
    properties: vec![
      prop("user", Value::String("alice".into()), FILE_A),
      prop("token", Value::String("hunter2".into()), FILE_A),
    ],
    ..node(&["credentials"], 0, FILE_A)
  };
  let declaration = with_children(node(&["api"], 1, FILE_A), vec![credentials]);
  let composition = compose(&registry, source(&[(FILE_A, "")]), vec![declaration]);
  assert!(!composition.has_errors(), "{:?}", composition.diagnostics());
  let masked = composition
    .effective_configuration(&id("api"), false)
    .expect("masked");
  let fibrae_config::EffectiveConfiguration::Singleton(Value::Mapping(mapping)) = masked else {
    panic!("expected singleton");
  };
  assert_eq!(
    mapping
      .get("credentials")
      .and_then(|value| value.get(&ConfigPath::key("token")).ok()),
    Some(&Value::String("hu***r2".into()))
  );
  let debug = format!("{composition:?}");
  assert!(!debug.contains("hunter2"), "{debug}");
}

#[test]
fn semantic_diff_after_recomposition_is_empty_for_comment_only_changes() {
  let registry = webui_registry();
  let declaration = with_props(
    node(&["webui"], 0, FILE_A),
    vec![prop("port", Value::Integer(9000), FILE_A)],
  );
  let before = compose(
    &registry,
    source(&[(FILE_A, "version 1\n")]),
    vec![declaration.clone()],
  );
  let after = compose(
    &registry,
    source(&[(FILE_A, "version 1\n// comment\n")]),
    vec![declaration],
  );
  assert_ne!(before.source_set_hash(), after.source_set_hash());
  assert_eq!(before.semantic_hash(), after.semantic_hash());
  assert!(!before.semantic_diff(&after).changed);
}

#[test]
fn diff_reports_singleton_to_dictionary_shape_changes() {
  let before_registry = PluginRegistry::new([registration(
    "audio.filter.gain",
    NodeKind::Singleton,
    Some(PluginSchema::new(
      vec![int_field("level", 1)],
      AdditionalFields::Deny,
    )),
  )])
  .expect("valid registry");
  let after_registry = PluginRegistry::new([registration(
    "audio.filter.gain",
    NodeKind::Dictionary,
    Some(PluginSchema::new(
      vec![int_field("level", 1)],
      AdditionalFields::Deny,
    )),
  )])
  .expect("valid registry");
  let before = compose(
    &before_registry,
    source(&[(FILE_A, "")]),
    vec![with_props(
      node(&["audio", "filter", "gain"], 0, FILE_A),
      vec![prop("level", Value::Integer(2), FILE_A)],
    )],
  );
  let after = compose(
    &after_registry,
    source(&[(FILE_A, "")]),
    vec![with_args(
      with_props(
        node(&["audio", "filter", "gain"], 0, FILE_A),
        vec![prop("level", Value::Integer(2), FILE_A)],
      ),
      vec![Value::String("left".into())],
    )],
  );
  let diff = before.semantic_diff(&after);
  assert!(diff.changed);
  // A node kind change is a whole-plugin change, not an instance-level change.
  assert!(
    diff
      .changes
      .iter()
      .any(|change| change.plugin_id == Some(id("audio.filter.gain"))
        && change.instance.is_none()
        && change.path == ConfigPath::empty())
  );
}

#[test]
fn resolved_target_debug_does_not_leak_secret_edits() {
  let schema = PluginSchema::new(
    vec![string_field("token", "").secret()],
    AdditionalFields::Deny,
  );
  let registry = PluginRegistry::new([registration("api", NodeKind::Singleton, Some(schema))])
    .expect("valid registry");
  let composition = compose(
    &registry,
    source(&[(FILE_A, "")]),
    vec![node(&["api"], 0, FILE_A)],
  );
  let edit = StructuredEdit {
    file: PathBuf::from(FILE_A),
    target: EditTarget::Existing {
      plugin_id: id("api"),
      instance: None,
      array_index: None,
      declaration_order: None,
    },
    change: EditChange::SetSecret {
      field: "token".into(),
      edit: SecretEdit::Set("hunter2".into()),
    },
  };
  let resolved = edit.resolve(&composition).expect("resolved");
  let rendered = format!("{resolved:?}");
  assert!(!rendered.contains("hunter2"), "{rendered}");
  let _: ResolvedEditTarget = resolved;
  let _ = FieldPlacement::Either;
  let _ = FieldAssignment {
    name: "x".into(),
    value: Value::Null,
  };
  let _ = RawEdit {
    file: PathBuf::from(FILE_A),
    text: String::new(),
    revealed: false,
  };
  let _ = ChangeKind::Changed;
  let _: SemanticDiff = SemanticDiff::unchanged();
  let _ = ConfigError::NotFound(ConfigPath::empty());
}

#[cfg(feature = "serde")]
#[test]
fn composition_types_round_trip_through_serde_json() {
  let registry = webui_registry();
  let composition = compose(
    &registry,
    source(&[(FILE_A, "")]),
    vec![with_props(
      node(&["webui"], 0, FILE_A),
      vec![prop("port", Value::Integer(9000), FILE_A)],
    )],
  );
  let json = serde_json::to_string(&composition.declaration_chains()).expect("chains serialize");
  let decoded: Vec<fibrae_config::DeclarationChain> =
    serde_json::from_str(&json).expect("chains deserialize");
  assert_eq!(decoded, composition.declaration_chains());
  let json = serde_json::to_string(
    &composition
      .effective_configuration(&id("webui"), false)
      .expect("effective"),
  )
  .expect("effective serializes");
  let decoded: fibrae_config::EffectiveConfiguration =
    serde_json::from_str(&json).expect("effective deserializes");
  assert_eq!(
    decoded,
    composition
      .effective_configuration(&id("webui"), false)
      .expect("effective")
  );
  let edit = StructuredEdit {
    file: PathBuf::from(FILE_A),
    target: EditTarget::Existing {
      plugin_id: id("webui"),
      instance: None,
      array_index: None,
      declaration_order: Some(0),
    },
    change: EditChange::SetField {
      field: "port".into(),
      value: Value::Integer(9001),
      placement: Some(FieldPlacement::Property),
    },
  };
  let json = serde_json::to_string(&edit).expect("edit serializes");
  let decoded: StructuredEdit = serde_json::from_str(&json).expect("edit deserializes");
  assert_eq!(decoded, edit);
  let secret = StructuredEdit {
    file: PathBuf::from(FILE_A),
    target: EditTarget::Existing {
      plugin_id: id("webui"),
      instance: None,
      array_index: None,
      declaration_order: None,
    },
    change: EditChange::SetSecret {
      field: "token".into(),
      edit: SecretEdit::Clear,
    },
  };
  let json = serde_json::to_string(&secret).expect("secret edit serializes");
  assert!(json.contains("set_secret"), "{json}");
  assert!(json.contains("clear"), "{json}");
  let decoded: StructuredEdit = serde_json::from_str(&json).expect("secret edit deserializes");
  assert_eq!(decoded, secret);
  let raw = RawEdit {
    file: PathBuf::from(FILE_A),
    text: "version 1\n".into(),
    revealed: false,
  };
  let json = serde_json::to_string(&raw).expect("raw edit serializes");
  assert_eq!(
    serde_json::from_str::<RawEdit>(&json).expect("raw edit deserializes"),
    raw
  );
  let diff = composition.semantic_diff(&composition);
  let json = serde_json::to_string(&diff).expect("diff serializes");
  assert_eq!(
    serde_json::from_str::<SemanticDiff>(&json).expect("diff deserializes"),
    diff
  );
}

#[test]
fn source_files_hide_contents_from_debug_output() {
  // Source files are not transport views: their Debug output names paths and
  // include sites without printing file contents, which may contain secrets.
  let source_set = SourceSet {
    roots: vec![PathBuf::from(FILE_A)],
    files: vec![SourceFile {
      path: PathBuf::from(FILE_A),
      content: "version 1\nwebui token=\"hunter2-secret\"\n".into(),
      root_index: 0,
      include_site: Some(IncludeSite {
        file: PathBuf::from(FILE_B),
        span: Span { start: 1, end: 2 },
        path: "a.kdl".into(),
      }),
    }],
  };
  let rendered = format!("{source_set:?}");
  assert!(!rendered.contains("hunter2"), "{rendered}");
  assert!(!rendered.contains("webui token"), "{rendered}");
  assert!(rendered.contains(FILE_A), "{rendered}");
  assert!(rendered.contains("a.kdl"), "{rendered}");
  let file_rendered = format!("{:?}", source_set.files[0]);
  assert!(!file_rendered.contains("hunter2"), "{file_rendered}");
  assert!(file_rendered.contains(FILE_A), "{file_rendered}");
  assert!(file_rendered.contains("root_index: 0"), "{file_rendered}");
}
