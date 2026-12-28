//! Semantic diff and structured edit target validation.

#![expect(clippy::expect_used, reason = "tests assert on fixture data")]

use std::path::{Path, PathBuf};

use fibrae_config::{
  AdditionalFields, ChangeKind, ConfigError, ConfigPath, ConfigurationCandidate,
  ConfigurationFormat, EditChange, EditTarget, FieldAssignment, FieldPlacement, FieldSchema,
  Mapping, NodeKind, ParsedNode, ParsedProperty, PluginId, PluginRegistration, PluginRegistry,
  PluginSchema, RawEdit, ResolvedEditTarget, SecretEdit, SemanticDiff, SourceFile, SourceSet, Span,
  StructuredEdit, Value, ValueSchema, compose,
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

fn sequence_field(name: &str, items: ValueSchema, default: Value) -> FieldSchema {
  FieldSchema::new(
    name,
    ValueSchema::Sequence {
      items: Box::new(items),
      min_len: None,
      max_len: None,
    },
  )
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

fn edit(file: &str, target: EditTarget, change: EditChange) -> StructuredEdit {
  StructuredEdit {
    file: PathBuf::from(file),
    target,
    change,
  }
}

fn existing(plugin: &str, instance: Option<&str>) -> EditTarget {
  EditTarget::Existing {
    plugin_id: id(plugin),
    instance: instance.map(str::to_owned),
    array_index: None,
    declaration_order: None,
  }
}

fn new(plugin: &str, instance: Option<&str>) -> EditTarget {
  EditTarget::New {
    plugin_id: id(plugin),
    instance: instance.map(str::to_owned),
  }
}

fn error_codes(error: ConfigError) -> Vec<String> {
  match error {
    ConfigError::Validation(diagnostics) => diagnostics
      .into_iter()
      .map(|diagnostic| diagnostic.code)
      .collect(),
    other => panic!("expected validation diagnostics, got {other:?}"),
  }
}

fn error_diagnostics(error: ConfigError) -> Vec<fibrae_config::Diagnostic> {
  match error {
    ConfigError::Validation(diagnostics) => diagnostics,
    other => panic!("expected validation diagnostics, got {other:?}"),
  }
}

// ---------------------------------------------------------------- semantic diff

fn compose_singleton(port: i64, extra: Option<(&str, Value)>) -> fibrae_config::Composition {
  let registry = webui_registry();
  let mut properties = vec![prop("port", Value::Integer(port), FILE_A)];
  if let Some((name, value)) = extra {
    properties.push(prop(name, value, FILE_A));
  }
  compose(
    &registry,
    source(&[(FILE_A, "")]),
    vec![with_props(node(&["webui"], 0, FILE_A), properties)],
  )
}

#[test]
fn identical_compositions_have_no_semantic_diff() {
  let before = compose_singleton(9000, None);
  let after = compose_singleton(9000, None);
  let diff = before.semantic_diff(&after);
  assert!(!diff.changed);
  assert!(diff.changes.is_empty());
  assert_eq!(diff, SemanticDiff::default());
}

#[test]
fn a_changed_field_is_reported_by_path_without_values() {
  let before = compose_singleton(9000, None);
  let after = compose_singleton(9001, None);
  let diff = before.semantic_diff(&after);
  assert!(diff.changed);
  assert_eq!(diff.changes.len(), 1);
  let change = &diff.changes[0];
  assert_eq!(change.kind, ChangeKind::Changed);
  assert_eq!(change.plugin_id, Some(id("webui")));
  assert_eq!(change.instance, None);
  assert_eq!(change.array_index, None);
  assert_eq!(change.path, ConfigPath::key("port"));
  let rendered = format!("{diff:?}");
  assert!(!rendered.contains("9000"), "{rendered}");
  assert!(!rendered.contains("9001"), "{rendered}");
}

#[test]
fn added_and_removed_unknown_fields_are_reported() {
  let registry = PluginRegistry::new([registration(
    "demo",
    NodeKind::Singleton,
    Some(PluginSchema::new(
      vec![string_field("name", "demo")],
      AdditionalFields::Allow,
    )),
  )])
  .expect("valid registry");
  let base = compose(
    &registry,
    source(&[(FILE_A, "")]),
    vec![with_props(
      node(&["demo"], 0, FILE_A),
      vec![prop("name", Value::String("x".into()), FILE_A)],
    )],
  );
  let with_extra = compose(
    &registry,
    source(&[(FILE_A, "")]),
    vec![with_props(
      node(&["demo"], 0, FILE_A),
      vec![
        prop("name", Value::String("x".into()), FILE_A),
        prop("extra", Value::Integer(1), FILE_A),
      ],
    )],
  );
  let added = base.semantic_diff(&with_extra);
  assert!(added.changed);
  assert_eq!(added.changes.len(), 1);
  assert_eq!(added.changes[0].kind, ChangeKind::Added);
  assert_eq!(added.changes[0].path, ConfigPath::key("extra"));
  let removed = with_extra.semantic_diff(&base);
  assert_eq!(removed.changes.len(), 1);
  assert_eq!(removed.changes[0].kind, ChangeKind::Removed);
  assert_eq!(removed.changes[0].path, ConfigPath::key("extra"));
}

#[test]
fn nested_mapping_and_sequence_changes_use_nested_paths() {
  let schema = PluginSchema::new(
    vec![
      mapping_field(
        "server",
        vec![string_field("host", "localhost"), int_field("port", 80)],
        AdditionalFields::Deny,
        Value::Mapping(Mapping::from_pairs([
          ("host", Value::String("localhost".into())),
          ("port", Value::Integer(80)),
        ])),
      ),
      sequence_field(
        "tags",
        string_schema(),
        Value::Sequence(vec![Value::String("a".into())]),
      ),
    ],
    AdditionalFields::Deny,
  );
  let registry = PluginRegistry::new([registration(
    "audio.engine",
    NodeKind::Singleton,
    Some(schema),
  )])
  .expect("valid registry");
  let make = |server_port: i64, tags: Vec<&str>| {
    let server = ParsedNode {
      properties: vec![prop("port", Value::Integer(server_port), FILE_A)],
      ..node(&["server"], 0, FILE_A)
    };
    let tags_node = ParsedNode {
      children: tags
        .iter()
        .map(|tag| ParsedNode {
          name: "item".into(),
          path: vec!["item".into()],
          args: vec![Value::String((*tag).to_owned())],
          properties: Vec::new(),
          children: Vec::new(),
          file: PathBuf::from(FILE_A),
          span: Span { start: 0, end: 1 },
          order: 0,
        })
        .collect(),
      ..node(&["tags"], 1, FILE_A)
    };
    compose(
      &registry,
      source(&[(FILE_A, "")]),
      vec![ParsedNode {
        children: vec![server, tags_node],
        ..node(&["audio", "engine"], 0, FILE_A)
      }],
    )
  };
  let before = make(80, vec!["a", "b"]);
  let after = make(90, vec!["a", "c", "d"]);
  let diff = before.semantic_diff(&after);
  let mut changes: Vec<(ChangeKind, String)> = diff
    .changes
    .iter()
    .map(|change| (change.kind, change.path.to_string()))
    .collect();
  changes.sort_by(|left, right| left.1.cmp(&right.1));
  assert_eq!(
    changes,
    [
      (ChangeKind::Changed, "server.port".to_owned()),
      (ChangeKind::Changed, "tags[1]".to_owned()),
      (ChangeKind::Added, "tags[2]".to_owned()),
    ]
  );
}

#[test]
fn dictionary_instances_are_added_removed_and_changed() {
  let schema = PluginSchema::new(vec![int_field("level", 1)], AdditionalFields::Deny);
  let registry = PluginRegistry::new([registration(
    "audio.filter.gain",
    NodeKind::Dictionary,
    Some(schema),
  )])
  .expect("valid registry");
  let make = |instances: Vec<(&str, i64)>| {
    let nodes = instances
      .into_iter()
      .enumerate()
      .map(|(index, (instance, level))| {
        with_args(
          with_props(
            node(&["audio", "filter", "gain"], index, FILE_A),
            vec![prop("level", Value::Integer(level), FILE_A)],
          ),
          vec![Value::String(instance.to_owned())],
        )
      })
      .collect();
    compose(&registry, source(&[(FILE_A, "")]), nodes)
  };
  let before = make(vec![("left", 1), ("right", 2)]);
  let after = make(vec![("left", 3), ("center", 4)]);
  let diff = before.semantic_diff(&after);
  let mut changes: Vec<(ChangeKind, Option<String>, String)> = diff
    .changes
    .iter()
    .map(|change| {
      (
        change.kind,
        change.instance.clone(),
        change.path.to_string(),
      )
    })
    .collect();
  changes.sort_by(|left, right| left.1.cmp(&right.1));
  assert_eq!(
    changes,
    [
      (
        ChangeKind::Added,
        Some("center".to_owned()),
        "<root>".to_owned()
      ),
      (
        ChangeKind::Changed,
        Some("left".to_owned()),
        "level".to_owned()
      ),
      (
        ChangeKind::Removed,
        Some("right".to_owned()),
        "<root>".to_owned()
      ),
    ]
  );
}

#[test]
fn array_items_are_added_removed_and_changed() {
  let schema = PluginSchema::new(vec![string_field("label", "")], AdditionalFields::Deny);
  let registry = PluginRegistry::new([registration(
    "audio.filter.noise",
    NodeKind::Array,
    Some(schema),
  )])
  .expect("valid registry");
  let make = |labels: Vec<&str>| {
    let nodes = labels
      .into_iter()
      .enumerate()
      .map(|(index, label)| {
        with_props(
          node(&["audio", "filter", "noise"], index, FILE_A),
          vec![prop("label", Value::String(label.to_owned()), FILE_A)],
        )
      })
      .collect();
    compose(&registry, source(&[(FILE_A, "")]), nodes)
  };
  let before = make(vec!["a", "b"]);
  let after = make(vec!["a", "c", "d"]);
  let diff = before.semantic_diff(&after);
  let mut changes: Vec<(ChangeKind, Option<usize>, String)> = diff
    .changes
    .iter()
    .map(|change| (change.kind, change.array_index, change.path.to_string()))
    .collect();
  changes.sort_by_key(|change| change.1);
  assert_eq!(
    changes,
    [
      (ChangeKind::Changed, Some(1), "label".to_owned()),
      (ChangeKind::Added, Some(2), "<root>".to_owned()),
    ]
  );
}

#[test]
fn opaque_node_changes_are_reported_by_node_path() {
  let registry = webui_registry();
  let make = |value: i64| {
    compose(
      &registry,
      source(&[(FILE_A, "")]),
      vec![with_props(
        node(&["missing", "plugin"], 0, FILE_A),
        vec![prop("value", Value::Integer(value), FILE_A)],
      )],
    )
  };
  let before = make(1);
  let after = make(2);
  let diff = before.semantic_diff(&after);
  assert_eq!(diff.changes.len(), 1);
  let change = &diff.changes[0];
  assert_eq!(change.kind, ChangeKind::Changed);
  assert_eq!(change.plugin_id, None);
  assert_eq!(change.instance, None);
  assert_eq!(change.array_index, None);
  assert_eq!(change.path, ConfigPath::keys(["missing", "plugin"]));

  let removed = after.semantic_diff(&compose(&registry, source(&[(FILE_A, "")]), Vec::new()));
  assert_eq!(removed.changes.len(), 1);
  assert_eq!(removed.changes[0].kind, ChangeKind::Removed);
  assert_eq!(
    removed.changes[0].path,
    ConfigPath::keys(["missing", "plugin"])
  );
}

#[test]
fn plugins_added_or_removed_from_the_registry_are_reported() {
  let with_webui = webui_registry();
  let empty = PluginRegistry::default();
  let make = |registry: &PluginRegistry| compose(registry, source(&[(FILE_A, "")]), Vec::new());
  let before = make(&empty);
  let after = make(&with_webui);
  let diff = before.semantic_diff(&after);
  assert!(diff.changed);
  assert_eq!(diff.changes.len(), 1);
  assert_eq!(diff.changes[0].kind, ChangeKind::Added);
  assert_eq!(diff.changes[0].plugin_id, Some(id("webui")));
  assert_eq!(diff.changes[0].path, ConfigPath::empty());
}

#[test]
fn secret_changes_are_reported_without_secret_values() {
  let schema = PluginSchema::new(
    vec![
      string_field("token", "").secret(),
      string_field("name", "demo"),
    ],
    AdditionalFields::Deny,
  );
  let registry = PluginRegistry::new([registration("api", NodeKind::Singleton, Some(schema))])
    .expect("valid registry");
  let make = |token: &str| {
    compose(
      &registry,
      source(&[(FILE_A, "")]),
      vec![with_props(
        node(&["api"], 0, FILE_A),
        vec![prop("token", Value::String(token.to_owned()), FILE_A)],
      )],
    )
  };
  let before = make("hunter2");
  let after = make("hunter3");
  let diff = before.semantic_diff(&after);
  assert_eq!(diff.changes.len(), 1);
  assert_eq!(diff.changes[0].kind, ChangeKind::Changed);
  assert_eq!(diff.changes[0].path, ConfigPath::key("token"));
  let rendered = format!("{diff:?}");
  assert!(!rendered.contains("hunter2"), "{rendered}");
  assert!(!rendered.contains("hunter3"), "{rendered}");
  // A secret change is not reported when the secret is unchanged.
  assert!(!before.semantic_diff(&make("hunter2")).changed);
}

// --------------------------------------------------------- edit target validation

fn webui_composition(declarations: Vec<ParsedNode>) -> fibrae_config::Composition {
  compose(&webui_registry(), source(&[(FILE_A, "")]), declarations)
}

#[test]
fn existing_targets_the_effective_declaration_and_reports_its_file() {
  let composition = webui_composition(vec![
    with_props(
      node(&["webui"], 1, FILE_A),
      vec![prop("port", Value::Integer(9000), FILE_A)],
    ),
    with_props(
      node(&["webui"], 5, FILE_B),
      vec![prop("port", Value::Integer(9001), FILE_B)],
    ),
  ]);
  assert!(!composition.has_errors(), "{:?}", composition.diagnostics());
  let target = edit(
    FILE_B,
    existing("webui", None),
    EditChange::SetField {
      field: "port".into(),
      value: Value::Integer(9002),
      placement: None,
    },
  );
  let resolved = target.resolve(&composition).expect("valid edit");
  assert_eq!(resolved.plugin_id, id("webui"));
  assert_eq!(resolved.node_kind, Some(NodeKind::Singleton));
  assert_eq!(resolved.instance, None);
  assert_eq!(resolved.array_index, None);
  assert_eq!(resolved.file, PathBuf::from(FILE_B));
  let declaration = resolved.declaration.clone().expect("existing declaration");
  assert_eq!(declaration.order, 5);
  assert!(declaration.effective);
  assert_eq!(
    composition.resolve_structured_edit(&target).expect("same"),
    resolved
  );
}

#[test]
fn an_overridden_declaration_can_be_targeted_by_declaration_order() {
  let composition = webui_composition(vec![
    with_props(
      node(&["webui"], 1, FILE_A),
      vec![prop("port", Value::Integer(9000), FILE_A)],
    ),
    with_props(
      node(&["webui"], 5, FILE_B),
      vec![prop("port", Value::Integer(9001), FILE_B)],
    ),
  ]);
  let target = edit(
    FILE_A,
    EditTarget::Existing {
      plugin_id: id("webui"),
      instance: None,
      array_index: None,
      declaration_order: Some(1),
    },
    EditChange::SetField {
      field: "port".into(),
      value: Value::Integer(7000),
      placement: None,
    },
  );
  let resolved = target.resolve(&composition).expect("valid edit");
  let declaration = resolved.declaration.expect("existing declaration");
  assert_eq!(declaration.order, 1);
  assert!(!declaration.effective);
  assert_eq!(resolved.file, PathBuf::from(FILE_A));
}

#[test]
fn existing_target_file_must_match_the_declaration_file() {
  let composition = webui_composition(vec![with_props(
    node(&["webui"], 1, FILE_A),
    vec![prop("port", Value::Integer(9000), FILE_A)],
  )]);
  let target = edit(FILE_B, existing("webui", None), EditChange::Delete);
  assert_eq!(
    error_codes(target.resolve(&composition).expect_err("wrong file")),
    ["invalid_edit"]
  );
}

#[test]
fn existing_target_requires_a_declaration() {
  let composition = webui_composition(Vec::new());
  let target = edit(
    FILE_A,
    existing("webui", None),
    EditChange::SetField {
      field: "port".into(),
      value: Value::Integer(9000),
      placement: None,
    },
  );
  let diagnostics = error_diagnostics(target.resolve(&composition).expect_err("implicit only"));
  assert_eq!(diagnostics[0].code, "invalid_edit");
  assert_eq!(diagnostics[0].plugin_id, Some(id("webui")));
  assert_eq!(diagnostics[0].file, Some(PathBuf::from(FILE_A)));
}

#[test]
fn new_targets_must_name_a_source_set_file_and_a_registered_plugin() {
  let composition = webui_composition(Vec::new());
  let unknown_file = edit(
    "/etc/fibrae/missing.kdl",
    new("webui", None),
    EditChange::Create { fields: Vec::new() },
  );
  assert_eq!(
    error_codes(
      unknown_file
        .resolve(&composition)
        .expect_err("file not in source set")
    ),
    ["invalid_edit"]
  );
  let unregistered = edit(
    FILE_A,
    new("other", None),
    EditChange::Create { fields: Vec::new() },
  );
  assert_eq!(
    error_codes(
      unregistered
        .resolve(&composition)
        .expect_err("unregistered plugin")
    ),
    ["invalid_edit"]
  );
  let valid = edit(
    FILE_A,
    new("webui", None),
    EditChange::Create {
      fields: vec![FieldAssignment {
        name: "port".into(),
        value: Value::Integer(9000),
      }],
    },
  );
  let resolved = valid.resolve(&composition).expect("valid new");
  assert!(resolved.declaration.is_none());
  assert_eq!(resolved.file, PathBuf::from(FILE_A));
  assert_eq!(resolved.node_kind, Some(NodeKind::Singleton));
}

#[test]
fn new_target_instance_rules_follow_the_node_kind() {
  let registry = PluginRegistry::new([
    registration("webui", NodeKind::Singleton, Some(webui_schema())),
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
  let create = || EditChange::Create { fields: Vec::new() };
  let singleton_with_instance = edit(FILE_A, new("webui", Some("x")), create());
  let dictionary_without_instance = edit(FILE_A, new("audio.filter.gain", None), create());
  let dictionary_with_empty_instance = edit(FILE_A, new("audio.filter.gain", Some("")), create());
  let array_with_instance = edit(FILE_A, new("audio.filter.noise", Some("x")), create());
  for target in [
    singleton_with_instance,
    dictionary_without_instance,
    dictionary_with_empty_instance,
    array_with_instance,
  ] {
    assert_eq!(
      error_codes(target.resolve(&composition).expect_err("bad instance")),
      ["invalid_edit"],
      "{target:?}"
    );
  }
  let dictionary = edit(FILE_A, new("audio.filter.gain", Some("left")), create());
  let resolved = dictionary.resolve(&composition).expect("valid dictionary");
  assert_eq!(resolved.instance.as_deref(), Some("left"));
  assert_eq!(resolved.node_kind, Some(NodeKind::Dictionary));
  let array = edit(FILE_A, new("audio.filter.noise", None), create());
  let resolved = array.resolve(&composition).expect("valid array");
  assert_eq!(resolved.instance, None);
  assert_eq!(resolved.node_kind, Some(NodeKind::Array));
}

#[test]
fn create_requires_a_new_target_and_field_changes_require_existing() {
  let composition = webui_composition(vec![with_props(
    node(&["webui"], 1, FILE_A),
    vec![prop("port", Value::Integer(9000), FILE_A)],
  )]);
  let create_existing = edit(
    FILE_A,
    existing("webui", None),
    EditChange::Create { fields: Vec::new() },
  );
  assert_eq!(
    error_codes(
      create_existing
        .resolve(&composition)
        .expect_err("create existing")
    ),
    ["invalid_edit"]
  );
  let set_new = edit(
    FILE_A,
    new("webui", None),
    EditChange::SetField {
      field: "port".into(),
      value: Value::Integer(9000),
      placement: None,
    },
  );
  assert_eq!(
    error_codes(set_new.resolve(&composition).expect_err("set new")),
    ["invalid_edit"]
  );
  let delete_new = edit(FILE_A, new("webui", None), EditChange::Delete);
  assert_eq!(
    error_codes(delete_new.resolve(&composition).expect_err("delete new")),
    ["invalid_edit"]
  );
}

#[test]
fn field_values_are_validated_against_the_schema() {
  let composition = webui_composition(vec![with_props(
    node(&["webui"], 1, FILE_A),
    vec![prop("port", Value::Integer(9000), FILE_A)],
  )]);
  let wrong_type = edit(
    FILE_A,
    existing("webui", None),
    EditChange::SetField {
      field: "port".into(),
      value: Value::String("nope".into()),
      placement: None,
    },
  );
  let diagnostics = error_diagnostics(wrong_type.resolve(&composition).expect_err("wrong type"));
  assert_eq!(diagnostics[0].code, "type");
  assert_eq!(diagnostics[0].path, ConfigPath::key("port"));
  assert_eq!(diagnostics[0].plugin_id, Some(id("webui")));
  assert!(!diagnostics[0].message.contains("nope"));

  let unknown = edit(
    FILE_A,
    existing("webui", None),
    EditChange::SetField {
      field: "mystery".into(),
      value: Value::Integer(1),
      placement: None,
    },
  );
  let diagnostics = error_diagnostics(unknown.resolve(&composition).expect_err("unknown field"));
  assert_eq!(diagnostics[0].code, "unknown_field");
  assert_eq!(diagnostics[0].path, ConfigPath::key("mystery"));

  let valid = edit(
    FILE_A,
    existing("webui", None),
    EditChange::SetField {
      field: "port".into(),
      value: Value::Integer(9100),
      placement: Some(FieldPlacement::Property),
    },
  );
  valid.resolve(&composition).expect("valid property");
}

#[test]
fn unknown_fields_in_edits_follow_the_additional_policy() {
  let allow_schema = PluginSchema::new(vec![string_field("name", "demo")], AdditionalFields::Allow);
  let typed_schema = PluginSchema::new(
    vec![string_field("name", "demo")],
    AdditionalFields::Schema(Box::new(ValueSchema::Integer {
      min: None,
      max: None,
    })),
  );
  let registry = PluginRegistry::new([
    registration("allow", NodeKind::Singleton, Some(allow_schema)),
    registration("typed", NodeKind::Singleton, Some(typed_schema)),
  ])
  .expect("valid registry");
  let composition = compose(
    &registry,
    source(&[(FILE_A, "")]),
    vec![node(&["allow"], 0, FILE_A), node(&["typed"], 1, FILE_A)],
  );
  let allow = edit(
    FILE_A,
    existing("allow", None),
    EditChange::SetField {
      field: "extra".into(),
      value: Value::String("anything".into()),
      placement: None,
    },
  );
  allow
    .resolve(&composition)
    .expect("allow policy accepts unknown");
  let typed_ok = edit(
    FILE_A,
    existing("typed", None),
    EditChange::SetField {
      field: "extra".into(),
      value: Value::Integer(1),
      placement: None,
    },
  );
  typed_ok
    .resolve(&composition)
    .expect("typed policy accepts integer");
  let typed_bad = edit(
    FILE_A,
    existing("typed", None),
    EditChange::SetField {
      field: "extra".into(),
      value: Value::String("not-an-integer".into()),
      placement: None,
    },
  );
  let diagnostics = error_diagnostics(typed_bad.resolve(&composition).expect_err("type mismatch"));
  assert_eq!(diagnostics[0].code, "type");
  assert_eq!(diagnostics[0].path, ConfigPath::key("extra"));
}

#[test]
fn placement_is_checked_for_edits() {
  let schema = PluginSchema::new(
    vec![
      string_field("name", "").property_only(),
      mapping_field(
        "nested",
        vec![string_field("inner", "")],
        AdditionalFields::Allow,
        Value::Mapping(Mapping::new()),
      ),
    ],
    AdditionalFields::Deny,
  );
  let registry = PluginRegistry::new([registration("demo", NodeKind::Singleton, Some(schema))])
    .expect("valid registry");
  let composition = compose(
    &registry,
    source(&[(FILE_A, "")]),
    vec![node(&["demo"], 0, FILE_A)],
  );
  let property_as_child = edit(
    FILE_A,
    existing("demo", None),
    EditChange::SetField {
      field: "name".into(),
      value: Value::String("x".into()),
      placement: Some(FieldPlacement::Child),
    },
  );
  assert_eq!(
    error_codes(
      property_as_child
        .resolve(&composition)
        .expect_err("property only")
    ),
    ["field"]
  );
  let mapping_as_property = edit(
    FILE_A,
    existing("demo", None),
    EditChange::SetField {
      field: "nested".into(),
      value: Value::Mapping(Mapping::new()),
      placement: Some(FieldPlacement::Property),
    },
  );
  assert_eq!(
    error_codes(
      mapping_as_property
        .resolve(&composition)
        .expect_err("child only")
    ),
    ["field"]
  );
  let mapping_as_child = edit(
    FILE_A,
    existing("demo", None),
    EditChange::SetField {
      field: "nested".into(),
      value: Value::Mapping(Mapping::new()),
      placement: Some(FieldPlacement::Child),
    },
  );
  mapping_as_child
    .resolve(&composition)
    .expect("mapping as child");
  let mapping_implicit = edit(
    FILE_A,
    existing("demo", None),
    EditChange::SetField {
      field: "nested".into(),
      value: Value::Mapping(Mapping::new()),
      placement: None,
    },
  );
  mapping_implicit
    .resolve(&composition)
    .expect("mapping placement is derived");
}

#[test]
fn secret_edits_require_secret_fields_and_field_edits_reject_them() {
  let schema = PluginSchema::new(
    vec![
      string_field("token", "").secret(),
      string_field("name", "demo"),
    ],
    AdditionalFields::Deny,
  );
  let registry = PluginRegistry::new([registration("api", NodeKind::Singleton, Some(schema))])
    .expect("valid registry");
  let composition = compose(
    &registry,
    source(&[(FILE_A, "")]),
    vec![with_props(
      node(&["api"], 0, FILE_A),
      vec![prop("name", Value::String("x".into()), FILE_A)],
    )],
  );
  let set_field_secret = edit(
    FILE_A,
    existing("api", None),
    EditChange::SetField {
      field: "token".into(),
      value: Value::String("hunter2".into()),
      placement: None,
    },
  );
  let diagnostics = error_diagnostics(
    set_field_secret
      .resolve(&composition)
      .expect_err("secret via SetField"),
  );
  assert_eq!(diagnostics[0].code, "secret");
  assert!(!diagnostics[0].message.contains("hunter2"));

  let set_secret_plain = edit(
    FILE_A,
    existing("api", None),
    EditChange::SetSecret {
      field: "name".into(),
      edit: SecretEdit::Set("hunter2".into()),
    },
  );
  assert_eq!(
    error_codes(
      set_secret_plain
        .resolve(&composition)
        .expect_err("non-secret")
    ),
    ["secret"]
  );
  let set_secret_unknown = edit(
    FILE_A,
    existing("api", None),
    EditChange::SetSecret {
      field: "mystery".into(),
      edit: SecretEdit::Set("hunter2".into()),
    },
  );
  assert_eq!(
    error_codes(
      set_secret_unknown
        .resolve(&composition)
        .expect_err("unknown")
    ),
    ["secret"]
  );
  let remove_secret = edit(
    FILE_A,
    existing("api", None),
    EditChange::RemoveField {
      field: "token".into(),
    },
  );
  assert_eq!(
    error_codes(
      remove_secret
        .resolve(&composition)
        .expect_err("remove secret")
    ),
    ["secret"]
  );

  for change in [
    EditChange::SetSecret {
      field: "token".into(),
      edit: SecretEdit::Keep,
    },
    EditChange::SetSecret {
      field: "token".into(),
      edit: SecretEdit::Set("hunter2".into()),
    },
    EditChange::SetSecret {
      field: "token".into(),
      edit: SecretEdit::Clear,
    },
  ] {
    edit(FILE_A, existing("api", None), change)
      .resolve(&composition)
      .expect("valid secret edit");
  }
  let wrong_secret_type = edit(
    FILE_A,
    existing("api", None),
    EditChange::SetSecret {
      field: "token".into(),
      edit: SecretEdit::Set("hunter2".into()),
    },
  );
  wrong_secret_type
    .resolve(&composition)
    .expect("secret value matches string schema");
  let remove_plain = edit(
    FILE_A,
    existing("api", None),
    EditChange::RemoveField {
      field: "name".into(),
    },
  );
  remove_plain
    .resolve(&composition)
    .expect("remove non-secret field");
}

#[test]
fn create_fields_are_validated_and_must_be_unique() {
  let composition = webui_composition(Vec::new());
  let valid = edit(
    FILE_A,
    new("webui", None),
    EditChange::Create {
      fields: vec![
        FieldAssignment {
          name: "enabled".into(),
          value: Value::Bool(false),
        },
        FieldAssignment {
          name: "port".into(),
          value: Value::Integer(9000),
        },
      ],
    },
  );
  valid.resolve(&composition).expect("valid create");

  let duplicate = edit(
    FILE_A,
    new("webui", None),
    EditChange::Create {
      fields: vec![
        FieldAssignment {
          name: "port".into(),
          value: Value::Integer(9000),
        },
        FieldAssignment {
          name: "port".into(),
          value: Value::Integer(9001),
        },
      ],
    },
  );
  assert_eq!(
    error_codes(duplicate.resolve(&composition).expect_err("duplicate")),
    ["field"]
  );
  let unknown = edit(
    FILE_A,
    new("webui", None),
    EditChange::Create {
      fields: vec![FieldAssignment {
        name: "mystery".into(),
        value: Value::Integer(1),
      }],
    },
  );
  assert_eq!(
    error_codes(unknown.resolve(&composition).expect_err("unknown")),
    ["unknown_field"]
  );
  let wrong_type = edit(
    FILE_A,
    new("webui", None),
    EditChange::Create {
      fields: vec![FieldAssignment {
        name: "port".into(),
        value: Value::String("nope".into()),
      }],
    },
  );
  assert_eq!(
    error_codes(wrong_type.resolve(&composition).expect_err("wrong type")),
    ["type"]
  );
}

#[test]
fn array_and_dictionary_existing_targets_resolve_by_index_or_order() {
  let registry = PluginRegistry::new([
    registration(
      "audio.filter.noise",
      NodeKind::Array,
      Some(PluginSchema::new(
        vec![string_field("label", "")],
        AdditionalFields::Deny,
      )),
    ),
    registration(
      "audio.filter.gain",
      NodeKind::Dictionary,
      Some(PluginSchema::new(
        vec![int_field("level", 1)],
        AdditionalFields::Deny,
      )),
    ),
  ])
  .expect("valid registry");
  let composition = compose(
    &registry,
    source(&[(FILE_A, "")]),
    vec![
      with_props(
        node(&["audio", "filter", "noise"], 0, FILE_A),
        vec![prop("label", Value::String("a".into()), FILE_A)],
      ),
      with_props(
        node(&["audio", "filter", "noise"], 1, FILE_A),
        vec![prop("label", Value::String("b".into()), FILE_A)],
      ),
      with_args(
        with_props(
          node(&["audio", "filter", "gain"], 2, FILE_A),
          vec![prop("level", Value::Integer(1), FILE_A)],
        ),
        vec![Value::String("left".into())],
      ),
      with_args(
        with_props(
          node(&["audio", "filter", "gain"], 3, FILE_A),
          vec![prop("level", Value::Integer(2), FILE_A)],
        ),
        vec![Value::String("left".into())],
      ),
    ],
  );
  assert!(!composition.has_errors(), "{:?}", composition.diagnostics());

  let array_index = edit(
    FILE_A,
    EditTarget::Existing {
      plugin_id: id("audio.filter.noise"),
      instance: None,
      array_index: Some(1),
      declaration_order: None,
    },
    EditChange::SetField {
      field: "label".into(),
      value: Value::String("c".into()),
      placement: None,
    },
  );
  let resolved = array_index.resolve(&composition).expect("array by index");
  assert_eq!(resolved.array_index, Some(1));
  assert_eq!(resolved.declaration.expect("declaration").order, 1);

  let array_order = edit(
    FILE_A,
    EditTarget::Existing {
      plugin_id: id("audio.filter.noise"),
      instance: None,
      array_index: None,
      declaration_order: Some(0),
    },
    EditChange::Delete,
  );
  let resolved = array_order.resolve(&composition).expect("array by order");
  assert_eq!(resolved.declaration.expect("declaration").order, 0);

  let array_missing = edit(
    FILE_A,
    EditTarget::Existing {
      plugin_id: id("audio.filter.noise"),
      instance: None,
      array_index: Some(5),
      declaration_order: None,
    },
    EditChange::Delete,
  );
  assert_eq!(
    error_codes(
      array_missing
        .resolve(&composition)
        .expect_err("out of range")
    ),
    ["invalid_edit"]
  );
  let array_no_selector = edit(
    FILE_A,
    EditTarget::Existing {
      plugin_id: id("audio.filter.noise"),
      instance: None,
      array_index: None,
      declaration_order: None,
    },
    EditChange::Delete,
  );
  assert_eq!(
    error_codes(
      array_no_selector
        .resolve(&composition)
        .expect_err("no selector")
    ),
    ["invalid_edit"]
  );

  let dictionary = edit(
    FILE_A,
    existing("audio.filter.gain", Some("left")),
    EditChange::SetField {
      field: "level".into(),
      value: Value::Integer(3),
      placement: None,
    },
  );
  let resolved = dictionary
    .resolve(&composition)
    .expect("dictionary effective");
  assert_eq!(resolved.declaration.expect("declaration").order, 3);
  let overridden = edit(
    FILE_A,
    EditTarget::Existing {
      plugin_id: id("audio.filter.gain"),
      instance: Some("left".into()),
      array_index: None,
      declaration_order: Some(2),
    },
    EditChange::SetField {
      field: "level".into(),
      value: Value::Integer(4),
      placement: None,
    },
  );
  let resolved = overridden.resolve(&composition).expect("overridden");
  assert_eq!(resolved.declaration.expect("declaration").order, 2);
  let unknown_instance = edit(
    FILE_A,
    existing("audio.filter.gain", Some("right")),
    EditChange::Delete,
  );
  assert_eq!(
    error_codes(
      unknown_instance
        .resolve(&composition)
        .expect_err("unknown instance")
    ),
    ["invalid_edit"]
  );
  let dictionary_without_instance = edit(
    FILE_A,
    existing("audio.filter.gain", None),
    EditChange::Delete,
  );
  assert_eq!(
    error_codes(
      dictionary_without_instance
        .resolve(&composition)
        .expect_err("no instance")
    ),
    ["invalid_edit"]
  );
  let array_with_instance = edit(
    FILE_A,
    EditTarget::Existing {
      plugin_id: id("audio.filter.noise"),
      instance: Some("x".into()),
      array_index: Some(0),
      declaration_order: None,
    },
    EditChange::Delete,
  );
  assert_eq!(
    error_codes(
      array_with_instance
        .resolve(&composition)
        .expect_err("instance on array")
    ),
    ["invalid_edit"]
  );
}

#[test]
fn delete_requires_an_existing_declaration_and_resolves() {
  let composition = webui_composition(vec![with_props(
    node(&["webui"], 1, FILE_A),
    vec![prop("port", Value::Integer(9000), FILE_A)],
  )]);
  let delete = edit(FILE_A, existing("webui", None), EditChange::Delete);
  let resolved = delete.resolve(&composition).expect("valid delete");
  assert_eq!(resolved.declaration.expect("declaration").order, 1);
}

#[test]
fn a_deleted_effective_declaration_reveals_the_previous_one() {
  // The declaration chain is the shared evidence for deletion reveal: the
  // earlier declaration stays in the chain as overridden, and the caller can
  // target it explicitly after deleting the effective one.
  let composition = webui_composition(vec![
    with_props(
      node(&["webui"], 1, FILE_A),
      vec![prop("port", Value::Integer(9000), FILE_A)],
    ),
    with_props(
      node(&["webui"], 5, FILE_B),
      vec![prop("port", Value::Integer(9001), FILE_B)],
    ),
  ]);
  let chain = &composition.declaration_chains()[0];
  assert_eq!(chain.declarations.len(), 2);
  assert!(!chain.declarations[0].effective);
  assert!(chain.declarations[1].effective);
  let remaining = webui_composition(vec![with_props(
    node(&["webui"], 1, FILE_A),
    vec![prop("port", Value::Integer(9000), FILE_A)],
  )]);
  let effective = remaining
    .effective_configuration(&id("webui"), false)
    .expect("effective");
  let fibrae_config::EffectiveConfiguration::Singleton(Value::Mapping(mapping)) = effective else {
    panic!("expected singleton");
  };
  assert_eq!(mapping.get("port"), Some(&Value::Integer(9000)));
}

// ------------------------------------------------------- format/candidate traits

struct StubFormat;

struct StubCandidate {
  composition: fibrae_config::Composition,
  roots: Vec<PathBuf>,
  saved: bool,
}

impl ConfigurationFormat for StubFormat {
  fn compose(
    &self,
    roots: &[PathBuf],
    registry: &PluginRegistry,
  ) -> Result<Box<dyn ConfigurationCandidate>, ConfigError> {
    let composition = compose(registry, SourceSet::default(), Vec::new());
    Ok(Box::new(StubCandidate {
      composition,
      roots: roots.to_vec(),
      saved: false,
    }))
  }
}

impl ConfigurationCandidate for StubCandidate {
  fn composition(&self) -> &fibrae_config::Composition {
    &self.composition
  }

  fn roots(&self) -> &[PathBuf] {
    &self.roots
  }

  fn recompose(&mut self) -> Result<(), ConfigError> {
    Ok(())
  }

  fn apply_structured(&mut self, _edit: StructuredEdit) -> Result<SemanticDiff, ConfigError> {
    Err(ConfigError::Unsupported("stub".into()))
  }

  fn apply_raw(&mut self, _edit: RawEdit) -> Result<SemanticDiff, ConfigError> {
    Err(ConfigError::Unsupported("stub".into()))
  }

  fn read_raw(&self, _file: &Path, _reveal: bool) -> Result<String, ConfigError> {
    Err(ConfigError::Unsupported("stub".into()))
  }

  fn save(&mut self) -> Result<(), ConfigError> {
    self.saved = true;
    Ok(())
  }
}

#[test]
fn configuration_format_and_candidate_traits_are_object_safe() {
  fn assert_send<T: Send>() {}
  assert_send::<StubCandidate>();
  let format: Box<dyn ConfigurationFormat> = Box::new(StubFormat);
  let roots = vec![PathBuf::from(FILE_A)];
  let mut candidate = format
    .compose(&roots, &webui_registry())
    .expect("stub compose");
  assert!(!candidate.composition().has_errors());
  assert_eq!(candidate.roots(), roots.as_slice());
  candidate.recompose().expect("recompose");
  assert!(candidate.read_raw(Path::new(FILE_A), false).is_err());
  let raw = RawEdit {
    file: PathBuf::from(FILE_A),
    text: "version 1\n".into(),
    revealed: false,
  };
  assert!(candidate.apply_raw(raw).is_err());
  let structured = edit(FILE_A, new("webui", None), EditChange::Delete);
  assert!(candidate.apply_structured(structured).is_err());
  candidate.save().expect("save");
}

#[test]
fn resolved_target_is_public_and_cloneable() {
  let composition = webui_composition(vec![with_props(
    node(&["webui"], 1, FILE_A),
    vec![prop("port", Value::Integer(9000), FILE_A)],
  )]);
  let target = edit(FILE_A, existing("webui", None), EditChange::Delete);
  let resolved: ResolvedEditTarget = target.resolve(&composition).expect("resolved");
  let cloned = resolved.clone();
  assert_eq!(cloned, resolved);
  assert_eq!(resolved.plugin_id, id("webui"));
  let _ = Value::Null;
}
#[test]
fn structured_field_edits_require_a_schema() {
  let mut registration = registration("audio.filter.gain", NodeKind::Dictionary, None);
  registration.dependencies = vec![fibrae_config::PluginDependency {
    id: id("audio.core"),
    requirement: "^1".into(),
  }];
  let registry = PluginRegistry::new([registration]).expect("valid registry");
  let composition = compose(
    &registry,
    source(&[(FILE_A, "")]),
    vec![node(&["audio", "core"], 0, FILE_A)],
  );
  let set = StructuredEdit {
    file: PathBuf::from(FILE_A),
    target: EditTarget::Existing {
      plugin_id: id("audio.core"),
      instance: None,
      array_index: None,
      declaration_order: None,
    },
    change: EditChange::SetField {
      field: "anything".into(),
      value: Value::Integer(1),
      placement: None,
    },
  };
  let diagnostics = error_diagnostics(set.resolve(&composition).expect_err("no schema"));
  assert_eq!(diagnostics[0].code, "invalid_edit");
  let delete = StructuredEdit {
    file: PathBuf::from(FILE_A),
    target: EditTarget::Existing {
      plugin_id: id("audio.core"),
      instance: None,
      array_index: None,
      declaration_order: None,
    },
    change: EditChange::Delete,
  };
  delete
    .resolve(&composition)
    .expect("delete needs no schema");
  let create = StructuredEdit {
    file: PathBuf::from(FILE_A),
    target: EditTarget::New {
      plugin_id: id("audio.core"),
      instance: None,
    },
    change: EditChange::Create { fields: Vec::new() },
  };
  create
    .resolve(&composition)
    .expect("empty create needs no schema");
  let create_fields = StructuredEdit {
    file: PathBuf::from(FILE_A),
    target: EditTarget::New {
      plugin_id: id("audio.core"),
      instance: None,
    },
    change: EditChange::Create {
      fields: vec![FieldAssignment {
        name: "anything".into(),
        value: Value::Integer(1),
      }],
    },
  };
  assert_eq!(
    error_codes(
      create_fields
        .resolve(&composition)
        .expect_err("fields need schema")
    ),
    ["invalid_edit"]
  );
}
