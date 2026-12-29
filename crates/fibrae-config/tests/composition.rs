//! Configuration composition: declarations, defaults, effective values,
//! declaration chains, hashes, semantic diff, and edit target resolution.

#![expect(clippy::expect_used, reason = "tests assert on fixture data")]

use std::path::PathBuf;

use fibrae_config::{
  AdditionalFields, ConfigPath, EffectiveConfiguration, FieldSchema, Mapping, NodeKind, ParsedNode,
  ParsedProperty, PluginId, PluginRegistration, PluginRegistry, PluginSchema, SourceFile,
  SourceSet, Span, Value, ValueSchema, compose,
};

const CONFIG_FILE: &str = "/etc/fibrae/config.kdl";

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

fn bool_field(name: &str, default: bool) -> FieldSchema {
  FieldSchema::new(name, ValueSchema::Bool).with_default(Value::Bool(default))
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

fn node(path: &[&str], order: usize) -> ParsedNode {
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
    file: PathBuf::from(CONFIG_FILE),
    span: Span {
      start: order * 10,
      end: order * 10 + 5,
    },
    order,
  }
}

fn prop(name: &str, value: Value) -> ParsedProperty {
  ParsedProperty {
    name: name.to_owned(),
    value,
    file: PathBuf::from(CONFIG_FILE),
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

fn scalar_child(name: &str, value: Value) -> ParsedNode {
  ParsedNode {
    name: name.to_owned(),
    path: vec![name.to_owned()],
    args: vec![value],
    properties: Vec::new(),
    children: Vec::new(),
    file: PathBuf::from(CONFIG_FILE),
    span: Span { start: 1, end: 2 },
    order: 0,
  }
}

fn single_file_source(content: &str) -> SourceSet {
  SourceSet {
    roots: vec![PathBuf::from(CONFIG_FILE)],
    files: vec![SourceFile {
      path: PathBuf::from(CONFIG_FILE),
      content: content.to_owned(),
      root_index: 0,
      include_site: None,
    }],
  }
}

fn mapping(pairs: Vec<(&str, Value)>) -> Value {
  Value::Mapping(Mapping::from_pairs(pairs))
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

#[test]
fn no_configuration_yields_schema_defaults_for_a_singleton() {
  let registry = webui_registry();
  let composition = compose(&registry, single_file_source("version 1\n"), Vec::new());
  assert!(!composition.has_errors(), "{:?}", composition.diagnostics());
  assert!(composition.diagnostics().is_empty());
  assert!(composition.declaration_chains().is_empty());
  assert!(composition.missing_plugins().is_empty());
  let expected = mapping(vec![
    ("enabled", Value::Bool(true)),
    ("port", Value::Integer(8080)),
  ]);
  assert_eq!(
    composition
      .effective_configuration(&id("webui"), false)
      .expect("effective configuration"),
    EffectiveConfiguration::Singleton(expected.clone())
  );
  assert_eq!(
    composition
      .effective_value(&id("webui"), None, None, false)
      .expect("effective value"),
    expected
  );
}

#[test]
fn defaults_are_not_materialized_as_nodes() {
  // No declarations at all: the implicit singleton's effective value is the
  // schema default, but no node, declaration, or opaque entry is created for
  // it, and the registry keeps its schema.
  let registry = webui_registry();
  let composition = compose(&registry, single_file_source("version 1\n"), Vec::new());
  assert!(!composition.has_errors(), "{:?}", composition.diagnostics());
  assert!(composition.diagnostics().is_empty());
  assert!(composition.declaration_chains().is_empty());
  assert!(composition.missing_plugins().is_empty());
  // The source set has only the file that was read; nothing was added for the
  // default value.
  assert_eq!(composition.source_set().files.len(), 1);
  assert_eq!(composition.source_set().files[0].content, "version 1\n");
  // The implicit singleton reads as the schema defaults.
  let expected = mapping(vec![
    ("enabled", Value::Bool(true)),
    ("port", Value::Integer(8080)),
  ]);
  assert_eq!(
    composition
      .effective_configuration(&id("webui"), false)
      .expect("effective configuration"),
    EffectiveConfiguration::Singleton(expected)
  );
  // A dictionary or array with no declarations has no instances at all, and
  // its schema default is not materialized either.
  let list_registry = PluginRegistry::new([
    registration("webui", NodeKind::Singleton, Some(webui_schema())),
    registration("audio.filter", NodeKind::Dictionary, Some(audio_schema())),
    registration("audio.hooks", NodeKind::Array, Some(noise_schema())),
  ])
  .expect("valid registry");
  let composition = compose(
    &list_registry,
    single_file_source("version 1\n"),
    Vec::new(),
  );
  assert!(!composition.has_errors(), "{:?}", composition.diagnostics());
  assert!(composition.declaration_chains().is_empty());
  assert_eq!(
    composition
      .effective_configuration(&id("audio.filter"), false)
      .expect("dictionary effective"),
    EffectiveConfiguration::Dictionary(Vec::new())
  );
  assert_eq!(
    composition
      .effective_configuration(&id("audio.hooks"), false)
      .expect("array effective"),
    EffectiveConfiguration::Array(Vec::new())
  );
  // Only the implicit singleton appears; no chain or node exists for the
  // unconfigured dictionary and array.
  assert!(composition.declaration_chains().is_empty());
}

#[test]
fn explicit_singleton_values_overlay_defaults() {
  let registry = webui_registry();
  let declaration = with_props(
    node(&["webui"], 3),
    vec![prop("port", Value::Integer(9000))],
  );
  let composition = compose(&registry, single_file_source(""), vec![declaration]);
  assert!(!composition.has_errors(), "{:?}", composition.diagnostics());
  let EffectiveConfiguration::Singleton(Value::Mapping(mapping)) = composition
    .effective_configuration(&id("webui"), false)
    .expect("effective configuration")
  else {
    panic!("expected a singleton configuration");
  };
  assert_eq!(mapping.get("enabled"), Some(&Value::Bool(true)));
  assert_eq!(mapping.get("port"), Some(&Value::Integer(9000)));

  let chains = composition.declaration_chains();
  assert_eq!(chains.len(), 1);
  assert_eq!(chains[0].plugin_id, id("webui"));
  assert_eq!(chains[0].instance, None);
  assert_eq!(chains[0].node_kind, Some(NodeKind::Singleton));
  assert_eq!(chains[0].declarations.len(), 1);
  let declaration = &chains[0].declarations[0];
  assert_eq!(declaration.plugin_id, id("webui"));
  assert_eq!(declaration.order, 3);
  assert_eq!(declaration.file, PathBuf::from(CONFIG_FILE));
  assert_eq!(declaration.span, Span { start: 30, end: 35 });
  assert!(declaration.effective);
}

#[test]
fn scalar_fields_can_be_written_as_child_nodes() {
  let registry = webui_registry();
  let declaration = with_children(
    node(&["webui"], 0),
    vec![scalar_child("enabled", Value::Bool(false))],
  );
  let composition = compose(&registry, single_file_source(""), vec![declaration]);
  assert!(!composition.has_errors(), "{:?}", composition.diagnostics());
  let EffectiveConfiguration::Singleton(Value::Mapping(mapping)) = composition
    .effective_configuration(&id("webui"), false)
    .expect("effective configuration")
  else {
    panic!("expected a singleton configuration");
  };
  assert_eq!(mapping.get("enabled"), Some(&Value::Bool(false)));
  assert_eq!(mapping.get("port"), Some(&Value::Integer(8080)));
}

#[test]
fn unknown_plugin_nodes_are_opaque_and_reported_missing_without_warnings() {
  let registry = webui_registry();
  let opaque = with_props(
    node(&["missing", "plugin"], 1),
    vec![prop("anything", Value::Integer(1))],
  );
  let composition = compose(&registry, single_file_source(""), vec![opaque]);
  assert!(
    composition.diagnostics().is_empty(),
    "{:?}",
    composition.diagnostics()
  );
  assert!(!composition.has_errors());
  assert_eq!(composition.missing_plugins(), [id("missing.plugin")]);
  assert_eq!(
    composition
      .effective_configuration(&id("missing.plugin"), false)
      .map_err(|error| error.code()),
    Err("not_found")
  );
  assert!(composition.declaration_chains().is_empty());
}

#[test]
fn a_dotted_node_name_is_one_opaque_segment_and_names_no_plugin() {
  let registry = PluginRegistry::new([registration(
    "audio.filter.gain",
    NodeKind::Dictionary,
    None,
  )])
  .expect("valid registry");
  let opaque = with_props(
    node(&["audio.filter.gain"], 0),
    vec![prop("gain", Value::Integer(1))],
  );
  let composition = compose(&registry, single_file_source(""), vec![opaque]);
  assert!(
    composition.diagnostics().is_empty(),
    "{:?}",
    composition.diagnostics()
  );
  assert!(composition.missing_plugins().is_empty());
  assert!(composition.declaration_chains().is_empty());
}

fn secret_schema() -> PluginSchema {
  PluginSchema::new(
    vec![
      string_field("token", "").secret(),
      string_field("name", "demo"),
    ],
    AdditionalFields::Deny,
  )
}

fn audio_schema() -> PluginSchema {
  PluginSchema::new(
    vec![
      mapping_field(
        "server",
        vec![string_field("host", "localhost"), int_field("port", 80)],
        AdditionalFields::Deny,
        mapping(vec![
          ("host", Value::String("localhost".into())),
          ("port", Value::Integer(80)),
        ]),
      ),
      sequence_field("tags", string_schema(), Value::Sequence(Vec::new())),
      string_field("mode", "normal"),
    ],
    AdditionalFields::Deny,
  )
}

fn gain_schema() -> PluginSchema {
  PluginSchema::new(
    vec![
      FieldSchema::new(
        "level",
        ValueSchema::Float {
          min: Some(0.0),
          max: Some(2.0),
        },
      )
      .with_default(Value::Float(1.0)),
    ],
    AdditionalFields::Deny,
  )
}

fn noise_schema() -> PluginSchema {
  PluginSchema::new(vec![string_field("label", "")], AdditionalFields::Deny)
}

fn child_node(name: &str, children: Vec<ParsedNode>) -> ParsedNode {
  ParsedNode {
    name: name.to_owned(),
    path: vec![name.to_owned()],
    args: Vec::new(),
    properties: Vec::new(),
    children,
    file: PathBuf::from(CONFIG_FILE),
    span: Span { start: 0, end: 1 },
    order: 0,
  }
}

fn value_child(name: &str, value: Value) -> ParsedNode {
  child_node(name, Vec::new()).with_args_value(value)
}

trait WithArgs {
  fn with_args_value(self, value: Value) -> Self;
}

impl WithArgs for ParsedNode {
  fn with_args_value(mut self, value: Value) -> Self {
    self.args = vec![value];
    self
  }
}

fn at_file(mut node: ParsedNode, file: &str) -> ParsedNode {
  node.file = PathBuf::from(file);
  node
}

#[test]
fn repeated_singleton_declarations_make_the_last_effective() {
  let registry = webui_registry();
  let first = at_file(
    with_props(
      node(&["webui"], 2),
      vec![prop("port", Value::Integer(9000))],
    ),
    "/etc/fibrae/first.kdl",
  );
  let second = at_file(
    with_props(
      node(&["webui"], 7),
      vec![prop("port", Value::Integer(9001))],
    ),
    "/etc/fibrae/second.kdl",
  );
  let composition = compose(&registry, single_file_source(""), vec![second, first]);
  assert!(!composition.has_errors(), "{:?}", composition.diagnostics());
  let EffectiveConfiguration::Singleton(Value::Mapping(mapping)) = composition
    .effective_configuration(&id("webui"), false)
    .expect("effective configuration")
  else {
    panic!("expected a singleton configuration");
  };
  assert_eq!(mapping.get("port"), Some(&Value::Integer(9001)));

  let chains = composition.declaration_chains();
  assert_eq!(chains.len(), 1);
  let declarations = &chains[0].declarations;
  assert_eq!(declarations.len(), 2);
  assert_eq!(declarations[0].order, 2);
  assert!(!declarations[0].effective);
  assert_eq!(declarations[0].file, PathBuf::from("/etc/fibrae/first.kdl"));
  assert_eq!(declarations[1].order, 7);
  assert!(declarations[1].effective);
  assert_eq!(
    declarations[1].file,
    PathBuf::from("/etc/fibrae/second.kdl")
  );
}

#[test]
fn dictionary_declarations_chain_per_instance_and_compose_into_a_map() {
  let registry = PluginRegistry::new([registration(
    "audio.filter.gain",
    NodeKind::Dictionary,
    Some(gain_schema()),
  )])
  .expect("valid registry");
  let left_first = with_args(
    with_props(
      node(&["audio", "filter", "gain"], 0),
      vec![prop("level", Value::Float(0.25))],
    ),
    vec![Value::String("left".into())],
  );
  let right = with_args(
    with_props(
      node(&["audio", "filter", "gain"], 1),
      vec![prop("level", Value::Float(0.5))],
    ),
    vec![Value::String("right".into())],
  );
  let left_last = with_args(
    with_props(
      node(&["audio", "filter", "gain"], 5),
      vec![prop("level", Value::Float(0.75))],
    ),
    vec![Value::String("left".into())],
  );
  let composition = compose(
    &registry,
    single_file_source(""),
    vec![left_first, right, left_last],
  );
  assert!(!composition.has_errors(), "{:?}", composition.diagnostics());

  let chains = composition.declaration_chains();
  assert_eq!(chains.len(), 2);
  assert_eq!(chains[0].plugin_id, id("audio.filter.gain"));
  assert_eq!(chains[0].instance.as_deref(), Some("left"));
  assert_eq!(chains[0].node_kind, Some(NodeKind::Dictionary));
  assert_eq!(chains[0].declarations.len(), 2);
  assert!(!chains[0].declarations[0].effective);
  assert!(chains[0].declarations[1].effective);
  assert_eq!(chains[0].declarations[1].instance.as_deref(), Some("left"));
  assert_eq!(chains[1].instance.as_deref(), Some("right"));
  assert_eq!(chains[1].declarations.len(), 1);
  assert!(chains[1].declarations[0].effective);

  let EffectiveConfiguration::Dictionary(instances) = composition
    .effective_configuration(&id("audio.filter.gain"), false)
    .expect("effective configuration")
  else {
    panic!("expected a dictionary configuration");
  };
  assert_eq!(instances.len(), 2);
  assert_eq!(instances[0].instance, "left");
  assert_eq!(
    instances[0].value.get(&ConfigPath::key("level")),
    Ok(&Value::Float(0.75))
  );
  assert_eq!(instances[1].instance, "right");
  assert_eq!(
    instances[1].value.get(&ConfigPath::key("level")),
    Ok(&Value::Float(0.5))
  );
  assert_eq!(
    composition
      .effective_value(&id("audio.filter.gain"), Some("right"), None, false)
      .expect("effective value")
      .get(&ConfigPath::key("level")),
    Ok(&Value::Float(0.5))
  );
}

#[test]
fn dictionary_nodes_require_exactly_one_non_empty_string_instance_id() {
  let registry = PluginRegistry::new([registration(
    "audio.filter.gain",
    NodeKind::Dictionary,
    Some(gain_schema()),
  )])
  .expect("valid registry");
  let missing = node(&["audio", "filter", "gain"], 0);
  let empty = with_args(
    node(&["audio", "filter", "gain"], 1),
    vec![Value::String(String::new())],
  );
  let non_string = with_args(
    node(&["audio", "filter", "gain"], 2),
    vec![Value::Integer(3)],
  );
  let extra = with_args(
    node(&["audio", "filter", "gain"], 3),
    vec![Value::String("left".into()), Value::String("extra".into())],
  );
  let composition = compose(
    &registry,
    single_file_source(""),
    vec![missing, empty, non_string, extra],
  );
  let codes: Vec<&str> = composition
    .diagnostics()
    .iter()
    .map(|diagnostic| diagnostic.code.as_str())
    .collect();
  assert_eq!(codes, ["instance", "instance", "instance", "node_kind"]);
  assert!(
    composition
      .diagnostics()
      .iter()
      .all(|diagnostic| diagnostic.plugin_id == Some(id("audio.filter.gain")))
  );
  assert!(composition.declaration_chains().is_empty());
  assert!(matches!(
    composition.effective_configuration(&id("audio.filter.gain"), false),
    Err(fibrae_config::ConfigError::Validation(_))
  ));
}

#[test]
fn array_declarations_append_in_order_and_every_item_is_effective() {
  let registry = PluginRegistry::new([registration(
    "audio.filter.noise",
    NodeKind::Array,
    Some(noise_schema()),
  )])
  .expect("valid registry");
  let later = with_props(
    node(&["audio", "filter", "noise"], 8),
    vec![prop("label", Value::String("third".into()))],
  );
  let early = with_props(
    node(&["audio", "filter", "noise"], 1),
    vec![prop("label", Value::String("first".into()))],
  );
  let middle = with_props(
    node(&["audio", "filter", "noise"], 4),
    vec![prop("label", Value::String("second".into()))],
  );
  let composition = compose(
    &registry,
    single_file_source(""),
    vec![later, early, middle],
  );
  assert!(!composition.has_errors(), "{:?}", composition.diagnostics());
  let chains = composition.declaration_chains();
  assert_eq!(chains.len(), 1);
  assert_eq!(chains[0].instance, None);
  let declarations = &chains[0].declarations;
  assert_eq!(declarations.len(), 3);
  for (index, declaration) in declarations.iter().enumerate() {
    assert_eq!(declaration.array_index, Some(index));
    assert!(declaration.effective);
  }
  assert_eq!(declarations[0].order, 1);
  assert_eq!(declarations[1].order, 4);
  assert_eq!(declarations[2].order, 8);

  let EffectiveConfiguration::Array(items) = composition
    .effective_configuration(&id("audio.filter.noise"), false)
    .expect("effective configuration")
  else {
    panic!("expected an array configuration");
  };
  let labels: Vec<&Value> = items
    .iter()
    .map(|item| item.get(&ConfigPath::key("label")).expect("label"))
    .collect();
  assert_eq!(
    labels,
    [
      &Value::String("first".into()),
      &Value::String("second".into()),
      &Value::String("third".into())
    ]
  );
  assert_eq!(
    composition
      .effective_value(&id("audio.filter.noise"), None, Some(1), false)
      .expect("effective value")
      .get(&ConfigPath::key("label")),
    Ok(&Value::String("second".into()))
  );
}

#[test]
fn singleton_and_array_nodes_reject_positional_arguments() {
  let registry = PluginRegistry::new([
    registration("webui", NodeKind::Singleton, Some(webui_schema())),
    registration("audio.filter.noise", NodeKind::Array, Some(noise_schema())),
  ])
  .expect("valid registry");
  let singleton = with_args(node(&["webui"], 0), vec![Value::String("extra".into())]);
  let array = with_args(
    node(&["audio", "filter", "noise"], 1),
    vec![Value::String("extra".into())],
  );
  let composition = compose(&registry, single_file_source(""), vec![singleton, array]);
  let codes: Vec<&str> = composition
    .diagnostics()
    .iter()
    .map(|diagnostic| diagnostic.code.as_str())
    .collect();
  assert_eq!(codes, ["node_kind", "node_kind"]);
  assert!(composition.declaration_chains().is_empty());
}

#[test]
fn node_name_must_match_its_path_and_namespace_nodes_are_errors() {
  let registry = PluginRegistry::new([registration(
    "audio.filter.gain",
    NodeKind::Dictionary,
    Some(gain_schema()),
  )])
  .expect("valid registry");
  let mismatched = ParsedNode {
    name: "gain".into(),
    path: vec!["audio".into(), "filter".into()],
    ..node(&["audio", "filter"], 0)
  };
  let namespace = node(&["audio", "filter"], 1);
  let composition = compose(
    &registry,
    single_file_source(""),
    vec![mismatched, namespace],
  );
  let codes: Vec<&str> = composition
    .diagnostics()
    .iter()
    .map(|diagnostic| diagnostic.code.as_str())
    .collect();
  assert_eq!(codes, ["node_kind", "namespace"]);
  assert!(composition.declaration_chains().is_empty());
}

#[test]
fn a_schema_less_registered_plugin_composes_as_an_unvalidated_singleton() {
  let mut registration = registration("audio.filter.gain", NodeKind::Dictionary, None);
  registration.dependencies = vec![fibrae_config::PluginDependency {
    id: id("audio.core"),
    requirement: "^1".into(),
  }];
  let registry = PluginRegistry::new([registration]).expect("valid registry");
  assert_eq!(registry.node_kind(&id("audio.core")), None);
  let core = with_props(
    node(&["audio", "core"], 0),
    vec![prop("anything", Value::Integer(1))],
  );
  let composition = compose(&registry, single_file_source(""), vec![core]);
  assert!(
    composition.diagnostics().is_empty(),
    "{:?}",
    composition.diagnostics()
  );
  let EffectiveConfiguration::Singleton(Value::Mapping(mapping)) = composition
    .effective_configuration(&id("audio.core"), false)
    .expect("effective configuration")
  else {
    panic!("expected a singleton configuration");
  };
  assert_eq!(mapping.get("anything"), Some(&Value::Integer(1)));
  assert_eq!(composition.declaration_chains().len(), 1);
  assert_eq!(composition.declaration_chains()[0].node_kind, None);
}

#[test]
fn mapping_fields_are_encoded_from_child_properties_and_child_nodes() {
  let registry = PluginRegistry::new([registration(
    "audio.engine",
    NodeKind::Singleton,
    Some(audio_schema()),
  )])
  .expect("valid registry");
  let server = ParsedNode {
    properties: vec![prop("host", Value::String("example".into()))],
    children: vec![value_child("port", Value::Integer(9000))],
    ..node(&["server"], 0)
  };
  let declaration = with_children(node(&["audio", "engine"], 1), vec![server]);
  let composition = compose(&registry, single_file_source(""), vec![declaration]);
  assert!(!composition.has_errors(), "{:?}", composition.diagnostics());
  let EffectiveConfiguration::Singleton(Value::Mapping(mapping)) = composition
    .effective_configuration(&id("audio.engine"), false)
    .expect("effective configuration")
  else {
    panic!("expected a singleton configuration");
  };
  assert_eq!(
    mapping
      .get("server")
      .and_then(|value| value.get(&ConfigPath::key("host")).ok()),
    Some(&Value::String("example".into()))
  );
  assert_eq!(
    mapping
      .get("server")
      .and_then(|value| value.get(&ConfigPath::key("port")).ok()),
    Some(&Value::Integer(9000))
  );
  assert_eq!(mapping.get("mode"), Some(&Value::String("normal".into())));
  assert_eq!(mapping.get("tags"), Some(&Value::Sequence(Vec::new())));
}

#[test]
fn nested_mapping_defaults_overlay_explicit_values() {
  let registry = PluginRegistry::new([registration(
    "audio.engine",
    NodeKind::Singleton,
    Some(audio_schema()),
  )])
  .expect("valid registry");
  let server = ParsedNode {
    properties: vec![prop("host", Value::String("example".into()))],
    ..node(&["server"], 0)
  };
  let declaration = with_children(node(&["audio", "engine"], 1), vec![server]);
  let composition = compose(&registry, single_file_source(""), vec![declaration]);
  let EffectiveConfiguration::Singleton(Value::Mapping(mapping)) = composition
    .effective_configuration(&id("audio.engine"), false)
    .expect("effective configuration")
  else {
    panic!("expected a singleton configuration");
  };
  assert_eq!(
    mapping
      .get("server")
      .and_then(|value| value.get(&ConfigPath::key("port")).ok()),
    Some(&Value::Integer(80))
  );
}

#[test]
fn sequence_fields_are_encoded_from_repeated_item_nodes() {
  let registry = PluginRegistry::new([registration(
    "audio.engine",
    NodeKind::Singleton,
    Some(audio_schema()),
  )])
  .expect("valid registry");
  let tags = child_node(
    "tags",
    vec![
      value_child("item", Value::String("one".into())),
      value_child("item", Value::String("two".into())),
    ],
  );
  let declaration = with_children(node(&["audio", "engine"], 0), vec![tags]);
  let composition = compose(&registry, single_file_source(""), vec![declaration]);
  assert!(!composition.has_errors(), "{:?}", composition.diagnostics());
  let EffectiveConfiguration::Singleton(Value::Mapping(mapping)) = composition
    .effective_configuration(&id("audio.engine"), false)
    .expect("effective configuration")
  else {
    panic!("expected a singleton configuration");
  };
  assert_eq!(
    mapping.get("tags"),
    Some(&Value::Sequence(vec![
      Value::String("one".into()),
      Value::String("two".into())
    ]))
  );
}

#[test]
fn a_field_written_as_both_property_and_child_node_is_an_error() {
  let registry = webui_registry();
  let declaration = with_children(
    with_props(
      node(&["webui"], 0),
      vec![prop("port", Value::Integer(9000))],
    ),
    vec![value_child("port", Value::Integer(9001))],
  );
  let composition = compose(&registry, single_file_source(""), vec![declaration]);
  assert_eq!(composition.diagnostics().len(), 1);
  let diagnostic = &composition.diagnostics()[0];
  assert_eq!(diagnostic.code, "both_forms");
  assert_eq!(diagnostic.path, ConfigPath::key("port"));
  assert_eq!(diagnostic.plugin_id, Some(id("webui")));
  assert_eq!(diagnostic.file, Some(PathBuf::from(CONFIG_FILE)));
  assert!(diagnostic.span.is_some());
  assert!(matches!(
    composition.effective_configuration(&id("webui"), false),
    Err(fibrae_config::ConfigError::Validation(_))
  ));
}

#[test]
fn field_placement_rules_are_enforced() {
  let placement_schema = PluginSchema::new(
    vec![
      string_field("name", "").property_only(),
      mapping_field(
        "nested",
        vec![string_field("inner", "")],
        AdditionalFields::Allow,
        mapping(Vec::new()),
      ),
    ],
    AdditionalFields::Deny,
  );
  let registry = PluginRegistry::new([registration(
    "demo",
    NodeKind::Singleton,
    Some(placement_schema),
  )])
  .expect("valid registry");
  let property_as_child = with_children(
    node(&["demo"], 0),
    vec![value_child("name", Value::String("x".into()))],
  );
  let mapping_as_property = with_props(
    node(&["demo"], 1),
    vec![prop("nested", Value::String("x".into()))],
  );
  let composition = compose(
    &registry,
    single_file_source(""),
    vec![property_as_child, mapping_as_property],
  );
  let codes: Vec<&str> = composition
    .diagnostics()
    .iter()
    .map(|diagnostic| diagnostic.code.as_str())
    .collect();
  assert_eq!(codes, ["field", "field"]);
}

#[test]
fn malformed_scalar_child_nodes_are_errors() {
  let registry = webui_registry();
  let declaration = with_children(
    node(&["webui"], 0),
    vec![
      child_node("enabled", Vec::new()),
      with_props(
        value_child("port", Value::Integer(1)),
        vec![prop("extra", Value::Bool(true))],
      ),
    ],
  );
  let composition = compose(&registry, single_file_source(""), vec![declaration]);
  let codes: Vec<&str> = composition
    .diagnostics()
    .iter()
    .map(|diagnostic| diagnostic.code.as_str())
    .collect();
  assert_eq!(codes, ["field", "field"]);
}

#[test]
fn unknown_field_policy_is_applied() {
  let allow_schema = PluginSchema::new(vec![string_field("name", "demo")], AdditionalFields::Allow);
  let deny_schema = PluginSchema::new(vec![string_field("name", "demo")], AdditionalFields::Deny);
  let typed_schema = PluginSchema::new(
    vec![string_field("name", "demo")],
    AdditionalFields::Schema(Box::new(ValueSchema::Integer {
      min: None,
      max: None,
    })),
  );
  let registry = PluginRegistry::new([
    registration("allow", NodeKind::Singleton, Some(allow_schema)),
    registration("deny", NodeKind::Singleton, Some(deny_schema)),
    registration("typed", NodeKind::Singleton, Some(typed_schema)),
  ])
  .expect("valid registry");

  let allow = with_children(
    with_props(node(&["allow"], 0), vec![prop("extra", Value::Integer(1))]),
    vec![value_child("thing", Value::String("value".into()))],
  );
  let deny = with_props(node(&["deny"], 1), vec![prop("extra", Value::Integer(1))]);
  let typed = with_children(
    node(&["typed"], 2),
    vec![value_child("extra", Value::String("not-an-integer".into()))],
  );
  let composition = compose(&registry, single_file_source(""), vec![allow, deny, typed]);
  let deny_diagnostics: Vec<&fibrae_config::Diagnostic> = composition
    .diagnostics()
    .iter()
    .filter(|diagnostic| diagnostic.plugin_id == Some(id("deny")))
    .collect();
  assert_eq!(deny_diagnostics.len(), 1);
  assert_eq!(deny_diagnostics[0].code, "unknown_field");
  assert_eq!(deny_diagnostics[0].path, ConfigPath::key("extra"));

  let typed_diagnostics: Vec<&fibrae_config::Diagnostic> = composition
    .diagnostics()
    .iter()
    .filter(|diagnostic| diagnostic.plugin_id == Some(id("typed")))
    .collect();
  assert_eq!(typed_diagnostics.len(), 1);
  assert_eq!(typed_diagnostics[0].code, "type");
  assert_eq!(typed_diagnostics[0].path, ConfigPath::key("extra"));

  let EffectiveConfiguration::Singleton(Value::Mapping(mapping)) = composition
    .effective_configuration(&id("allow"), false)
    .expect("allow is valid")
  else {
    panic!("expected a singleton configuration");
  };
  assert_eq!(mapping.get("extra"), Some(&Value::Integer(1)));
  assert_eq!(mapping.get("thing"), Some(&Value::String("value".into())));
}

#[test]
fn schema_validation_diagnostics_carry_plugin_file_span_and_path_without_values() {
  let registry = webui_registry();
  let declaration = with_props(
    node(&["webui"], 0),
    vec![prop("port", Value::String("not-an-integer".into()))],
  );
  let composition = compose(&registry, single_file_source(""), vec![declaration]);
  assert_eq!(composition.diagnostics().len(), 1);
  let diagnostic = &composition.diagnostics()[0];
  assert_eq!(diagnostic.code, "type");
  assert_eq!(diagnostic.path, ConfigPath::key("port"));
  assert_eq!(diagnostic.plugin_id, Some(id("webui")));
  assert_eq!(diagnostic.file, Some(PathBuf::from(CONFIG_FILE)));
  assert_eq!(diagnostic.span, Some(Span { start: 0, end: 5 }));
  assert!(!diagnostic.message.contains("not-an-integer"));
  assert!(composition.has_errors());
  let Err(fibrae_config::ConfigError::Validation(errors)) =
    composition.effective_configuration(&id("webui"), false)
  else {
    panic!("invalid configuration must not yield an effective value");
  };
  assert_eq!(errors.len(), 1);
  assert_eq!(errors[0].code, "type");
}

#[test]
fn secret_fields_are_masked_by_default_and_revealed_on_request() {
  let registry = PluginRegistry::new([registration(
    "api",
    NodeKind::Singleton,
    Some(secret_schema()),
  )])
  .expect("valid registry");
  let declaration = with_props(
    node(&["api"], 0),
    vec![prop("token", Value::String("hunter2".into()))],
  );
  let composition = compose(&registry, single_file_source(""), vec![declaration]);
  assert!(!composition.has_errors(), "{:?}", composition.diagnostics());

  let masked = composition
    .effective_configuration(&id("api"), false)
    .expect("masked configuration");
  let EffectiveConfiguration::Singleton(Value::Mapping(mapping)) = &masked else {
    panic!("expected a singleton configuration");
  };
  assert_eq!(mapping.get("token"), Some(&Value::String("hu***r2".into())));
  assert_eq!(mapping.get("name"), Some(&Value::String("demo".into())));
  let rendered = format!("{masked:?}");
  assert!(!rendered.contains("hunter2"), "{rendered}");

  let revealed = composition
    .effective_configuration(&id("api"), true)
    .expect("revealed configuration");
  let EffectiveConfiguration::Singleton(Value::Mapping(mapping)) = revealed else {
    panic!("expected a singleton configuration");
  };
  assert_eq!(mapping.get("token"), Some(&Value::String("hunter2".into())));
  assert_eq!(
    composition
      .effective_value(&id("api"), None, None, false)
      .expect("masked value")
      .get(&ConfigPath::key("token")),
    Ok(&Value::String("hu***r2".into()))
  );
  let debug = format!("{composition:?}");
  assert!(!debug.contains("hunter2"), "{debug}");
}

#[test]
fn missing_plugins_are_sorted_and_deduplicated() {
  let registry = webui_registry();
  let composition = compose(
    &registry,
    single_file_source(""),
    vec![
      node(&["zeta"], 0),
      node(&["alpha", "beta"], 1),
      node(&["zeta"], 2),
      node(&["audio", "filter"], 3),
    ],
  );
  assert!(composition.diagnostics().is_empty());
  assert_eq!(
    composition.missing_plugins(),
    [id("alpha.beta"), id("audio.filter"), id("zeta")]
  );
}

#[test]
fn effective_configuration_for_an_unknown_plugin_is_not_found() {
  let registry = webui_registry();
  let composition = compose(&registry, single_file_source(""), Vec::new());
  assert!(matches!(
    composition.effective_configuration(&id("unknown"), false),
    Err(fibrae_config::ConfigError::NotFound(_))
  ));
}

#[test]
fn declarations_are_ordered_by_plugin_id_and_instance() {
  let registry = PluginRegistry::new([
    registration("b", NodeKind::Singleton, None),
    registration("a", NodeKind::Singleton, None),
    registration("c", NodeKind::Dictionary, None),
  ])
  .expect("valid registry");
  let composition = compose(
    &registry,
    single_file_source(""),
    vec![
      with_args(node(&["c"], 0), vec![Value::String("second".into())]),
      node(&["b"], 1),
      with_args(node(&["c"], 2), vec![Value::String("first".into())]),
      node(&["a"], 3),
    ],
  );
  let keys: Vec<(String, Option<String>)> = composition
    .declaration_chains()
    .iter()
    .map(|chain| (chain.plugin_id.to_string(), chain.instance.clone()))
    .collect();
  assert_eq!(
    keys,
    [
      ("a".to_owned(), None),
      ("b".to_owned(), None),
      ("c".to_owned(), Some("first".to_owned())),
      ("c".to_owned(), Some("second".to_owned())),
    ]
  );
}

#[test]
fn source_set_hash_tracks_files_and_semantic_hash_tracks_effective_configuration() {
  let registry = webui_registry();
  let declaration = with_props(
    node(&["webui"], 0),
    vec![prop("port", Value::Integer(9000))],
  );
  let first = compose(
    &registry,
    single_file_source("version 1\n// a comment\n"),
    vec![declaration.clone()],
  );
  let commented = compose(
    &registry,
    single_file_source("version 1\n// another comment\n"),
    vec![declaration.clone()],
  );
  assert_ne!(
    first.source_set_hash(),
    commented.source_set_hash(),
    "comment edits change the source-set hash"
  );
  assert_eq!(
    first.semantic_hash(),
    commented.semantic_hash(),
    "comment edits do not change the semantic hash"
  );

  let changed = compose(
    &registry,
    single_file_source("version 1\n// a comment\n"),
    vec![with_props(
      node(&["webui"], 0),
      vec![prop("port", Value::Integer(9001))],
    )],
  );
  assert_ne!(first.semantic_hash(), changed.semantic_hash());
  assert_eq!(
    first.source_set_hash(),
    changed.source_set_hash(),
    "the source-set hash covers files, not composed nodes"
  );
}

#[test]
fn semantic_hash_covers_defaults_secrets_opaque_nodes_and_array_order() {
  let webui = webui_registry();
  let defaults = compose(&webui, single_file_source(""), Vec::new());
  let explicit_default = compose(
    &webui,
    single_file_source(""),
    vec![with_props(
      node(&["webui"], 0),
      vec![
        prop("enabled", Value::Bool(true)),
        prop("port", Value::Integer(8080)),
      ],
    )],
  );
  assert_eq!(
    defaults.semantic_hash(),
    explicit_default.semantic_hash(),
    "an explicit value equal to the default is not a semantic change"
  );

  let secret_registry = PluginRegistry::new([registration(
    "api",
    NodeKind::Singleton,
    Some(secret_schema()),
  )])
  .expect("valid registry");
  let secret_one = compose(
    &secret_registry,
    single_file_source(""),
    vec![with_props(
      node(&["api"], 0),
      vec![prop("token", Value::String("hunter2".into()))],
    )],
  );
  let secret_two = compose(
    &secret_registry,
    single_file_source(""),
    vec![with_props(
      node(&["api"], 0),
      vec![prop("token", Value::String("hunter3".into()))],
    )],
  );
  assert_ne!(secret_one.semantic_hash(), secret_two.semantic_hash());
  assert!(!secret_one.semantic_hash().to_hex().contains("hunter2"));

  let opaque_one = compose(
    &webui,
    single_file_source(""),
    vec![with_props(
      node(&["missing"], 0),
      vec![prop("value", Value::Integer(1))],
    )],
  );
  let opaque_two = compose(
    &webui,
    single_file_source(""),
    vec![with_props(
      node(&["missing"], 0),
      vec![prop("value", Value::Integer(2))],
    )],
  );
  assert_ne!(opaque_one.semantic_hash(), opaque_two.semantic_hash());

  let noise_registry = PluginRegistry::new([registration(
    "audio.filter.noise",
    NodeKind::Array,
    Some(noise_schema()),
  )])
  .expect("valid registry");
  let forward = compose(
    &noise_registry,
    single_file_source(""),
    vec![
      with_props(
        node(&["audio", "filter", "noise"], 0),
        vec![prop("label", Value::String("a".into()))],
      ),
      with_props(
        node(&["audio", "filter", "noise"], 1),
        vec![prop("label", Value::String("b".into()))],
      ),
    ],
  );
  let backward = compose(
    &noise_registry,
    single_file_source(""),
    vec![
      with_props(
        node(&["audio", "filter", "noise"], 1),
        vec![prop("label", Value::String("b".into()))],
      ),
      with_props(
        node(&["audio", "filter", "noise"], 0),
        vec![prop("label", Value::String("a".into()))],
      ),
    ],
  );
  assert_eq!(
    forward.semantic_hash(),
    backward.semantic_hash(),
    "array order comes from declaration order, not input order"
  );
  let swapped = compose(
    &noise_registry,
    single_file_source(""),
    vec![
      with_props(
        node(&["audio", "filter", "noise"], 0),
        vec![prop("label", Value::String("b".into()))],
      ),
      with_props(
        node(&["audio", "filter", "noise"], 1),
        vec![prop("label", Value::String("a".into()))],
      ),
    ],
  );
  assert_ne!(forward.semantic_hash(), swapped.semantic_hash());
}
