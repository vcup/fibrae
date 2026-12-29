//! Registry classification, schema validation, defaults, and secret masking.

#![expect(clippy::expect_used, reason = "tests assert on fixture data")]

use std::collections::BTreeSet;

use fibrae_config::{
  AdditionalFields, FieldPlacement, FieldSchema, FormMeta, NodeClass, NodeKind, PluginDependency,
  PluginId, PluginRegistration, PluginRegistry, PluginSchema, RegistryError, SecretMask, Value,
  ValueSchema,
};

fn string_field(name: &str, default: &str) -> FieldSchema {
  FieldSchema::new(
    name,
    ValueSchema::String {
      min_len: None,
      max_len: None,
    },
  )
  .with_default(Value::String(default.into()))
}

fn schema(fields: Vec<FieldSchema>, additional: AdditionalFields) -> PluginSchema {
  PluginSchema { fields, additional }
}

fn registration(id: &str, kind: NodeKind, schema: Option<PluginSchema>) -> PluginRegistration {
  PluginRegistration {
    id: PluginId::parse(id).expect("valid ID"),
    node_kind: Some(kind),
    schema,
    dependencies: Vec::new(),
    conflicts: Vec::new(),
  }
}

#[test]
fn registry_classifies_instances_namespaces_and_opaque_nodes() {
  let registry = PluginRegistry::new([
    registration("audio.filter.gain", NodeKind::Dictionary, None),
    registration("audio.filter.noise", NodeKind::Array, None),
    registration("webui", NodeKind::Singleton, None),
  ])
  .expect("valid registry");

  assert_eq!(
    registry.classify(&["audio", "filter", "gain"]),
    NodeClass::Instance {
      plugin_id: PluginId::parse("audio.filter.gain").expect("valid"),
      node_kind: Some(NodeKind::Dictionary),
    }
  );
  assert_eq!(
    registry.classify(&["audio", "filter"]),
    NodeClass::Namespace
  );
  assert_eq!(registry.classify(&["audio"]), NodeClass::Namespace);
  assert_eq!(
    registry.classify(&["webui"]),
    NodeClass::Instance {
      plugin_id: PluginId::parse("webui").expect("valid"),
      node_kind: Some(NodeKind::Singleton),
    }
  );
  assert_eq!(registry.classify(&["unknown", "plugin"]), NodeClass::Opaque);
  // A node name containing a dot is one opaque segment and matches no ID.
  assert_eq!(registry.classify(&["audio.filter.gain"]), NodeClass::Opaque);
  assert_eq!(
    registry.classify(&["audio", "filter.gain"]),
    NodeClass::Opaque
  );
  assert_eq!(registry.classify::<&str>(&[]), NodeClass::Namespace);
}

#[test]
fn registry_ids_are_sorted_and_lookup_works() {
  let registry = PluginRegistry::new([
    registration("webui", NodeKind::Singleton, None),
    registration("audio.filter.gain", NodeKind::Dictionary, None),
    registration("audio.core", NodeKind::Singleton, None),
  ])
  .expect("valid registry");
  let ids: Vec<String> = registry.ids().map(ToString::to_string).collect();
  assert_eq!(ids, ["audio.core", "audio.filter.gain", "webui"]);
  let gain = PluginId::parse("audio.filter.gain").expect("valid");
  assert_eq!(registry.node_kind(&gain), Some(NodeKind::Dictionary));
  assert!(registry.schema(&gain).is_none());
  assert_eq!(
    registry.node_kind(&PluginId::parse("missing").expect("valid")),
    None
  );
}

#[test]
fn registry_rejects_prefix_conflicts_in_both_directions() {
  let shorter = PluginId::parse("audio.filter").expect("valid");
  let longer = PluginId::parse("audio.filter.gain").expect("valid");
  let error = PluginRegistry::new([
    registration("audio.filter.gain", NodeKind::Dictionary, None),
    registration("audio.filter", NodeKind::Singleton, None),
  ])
  .expect_err("prefix conflict");
  assert!(matches!(error, RegistryError::PrefixConflict { .. }));
  assert_eq!(error.code(), "prefix_conflict");
  // Reverse registration order is rejected too.
  let error = PluginRegistry::new([
    registration("audio.filter", NodeKind::Singleton, None),
    registration("audio.filter.gain", NodeKind::Dictionary, None),
  ])
  .expect_err("prefix conflict");
  assert!(matches!(error, RegistryError::PrefixConflict { .. }));
  // Sibling names that share only a textual prefix are fine.
  PluginRegistry::new([
    registration("audio.filter", NodeKind::Singleton, None),
    registration("audio.filters", NodeKind::Singleton, None),
  ])
  .expect("no segment-prefix conflict");
  let _ = (shorter, longer);
}

#[test]
fn registry_rejects_a_node_kind_conflict() {
  let error = PluginRegistry::new([
    registration("webui", NodeKind::Singleton, None),
    registration("webui", NodeKind::Dictionary, None),
  ])
  .expect_err("node kind conflict");
  assert!(matches!(error, RegistryError::NodeKindConflict { .. }));
  assert_eq!(error.code(), "node_kind_conflict");
}

#[test]
fn registry_accepts_matching_candidates_and_dependency_only_ids() {
  let mut registration_a = registration("audio.filter.gain", NodeKind::Dictionary, None);
  registration_a.dependencies = vec![PluginDependency {
    id: PluginId::parse("audio.core").expect("valid"),
    requirement: "^1".into(),
  }];
  let registration_b = registration("audio.filter.gain", NodeKind::Dictionary, None);
  let registry =
    PluginRegistry::new([registration_a, registration_b]).expect("compatible candidates");
  let core = PluginId::parse("audio.core").expect("valid");
  assert_eq!(registry.node_kind(&core), None);
  assert!(registry.schema(&core).is_none());
  assert_eq!(
    registry.classify(&["audio", "core"]),
    NodeClass::Instance {
      plugin_id: core,
      node_kind: None,
    }
  );
  assert_eq!(registry.classify(&["audio"]), NodeClass::Namespace);
}

#[test]
fn registry_register_is_incremental_and_validates_schemas() {
  let mut registry = PluginRegistry::default();
  registry
    .register(registration("webui", NodeKind::Singleton, None))
    .expect("first registration");
  let duplicate_kind = registration("webui", NodeKind::Array, None);
  assert!(matches!(
    registry.register(duplicate_kind),
    Err(RegistryError::NodeKindConflict { .. })
  ));
  let invalid_schema = schema(
    vec![
      FieldSchema::new(
        "name",
        ValueSchema::String {
          min_len: None,
          max_len: None,
        },
      )
      .with_default(Value::Integer(1)),
    ],
    AdditionalFields::Allow,
  );
  let error = registry
    .register(registration(
      "other",
      NodeKind::Singleton,
      Some(invalid_schema),
    ))
    .expect_err("default does not match schema");
  assert!(matches!(error, RegistryError::InvalidSchema(_)));
  assert_eq!(error.code(), "invalid_schema");
}

#[test]
fn a_rejected_registration_leaves_the_registry_unchanged() {
  let mut registry = PluginRegistry::new([registration("webui", NodeKind::Singleton, None)])
    .expect("valid registry");
  let before = registry.clone();
  let mut conflicting = registration("webui", NodeKind::Array, None);
  conflicting.dependencies = vec![PluginDependency {
    id: PluginId::parse("audio.core").expect("valid"),
    requirement: "^1".into(),
  }];
  assert!(registry.register(conflicting).is_err());
  assert_eq!(
    registry, before,
    "a failed registration must not add dependencies"
  );
  assert!(
    !registry.contains(&PluginId::parse("audio.core").expect("valid")),
    "dependency IDs from a rejected registration are not registered"
  );
}

#[test]
fn registry_reports_missing_plugin_paths_only_for_valid_segments() {
  let registry = PluginRegistry::new([registration(
    "audio.filter.gain",
    NodeKind::Dictionary,
    None,
  )])
  .expect("valid registry");
  assert_eq!(
    registry.missing_plugin_path(&["unknown", "plugin"]),
    Some(PluginId::parse("unknown.plugin").expect("valid"))
  );
  assert_eq!(registry.missing_plugin_path(&["audio", "filter"]), None);
  assert_eq!(
    registry.missing_plugin_path(&["audio", "filter", "gain"]),
    None
  );
  assert_eq!(registry.missing_plugin_path(&["audio.filter.gain"]), None);
  assert_eq!(
    registry.missing_plugin_path(&["unknown", "plugin.name"]),
    None
  );
  assert_eq!(registry.missing_plugin_path(&["version"]), None);
}

#[test]
fn schemas_validate_defaults_and_structure() {
  let valid = schema(
    vec![
      FieldSchema::new(
        "name",
        ValueSchema::String {
          min_len: Some(1),
          max_len: None,
        },
      )
      .with_default(Value::String("default".into())),
      FieldSchema::new(
        "port",
        ValueSchema::Integer {
          min: Some(1),
          max: Some(65535),
        },
      )
      .with_default(Value::Integer(8080)),
      FieldSchema::new(
        "tags",
        ValueSchema::Sequence {
          items: Box::new(ValueSchema::String {
            min_len: None,
            max_len: None,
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
  valid.validate_structure().expect("valid schema");

  let out_of_range = schema(
    vec![
      FieldSchema::new(
        "port",
        ValueSchema::Integer {
          min: Some(1),
          max: Some(10),
        },
      )
      .with_default(Value::Integer(99)),
    ],
    AdditionalFields::Allow,
  );
  assert!(matches!(
    out_of_range.validate_structure(),
    Err(fibrae_config::SchemaError::InvalidDefault { .. })
  ));

  let nested_invalid = schema(
    vec![
      FieldSchema::new(
        "nested",
        ValueSchema::Mapping {
          fields: vec![
            FieldSchema::new(
              "inner",
              ValueSchema::String {
                min_len: None,
                max_len: None,
              },
            )
            .with_default(Value::Integer(5)),
          ],
          additional: AdditionalFields::Allow,
        },
      )
      .with_default(Value::Mapping(Default::default()))
      .child_only(),
    ],
    AdditionalFields::Allow,
  );
  assert!(nested_invalid.validate_structure().is_err());
}

#[test]
fn secret_fields_must_be_strings() {
  let invalid = schema(
    vec![
      FieldSchema::new(
        "token",
        ValueSchema::String {
          min_len: None,
          max_len: None,
        },
      )
      .with_default(Value::String("default".into()))
      .secret(),
      FieldSchema::new(
        "retries",
        ValueSchema::Integer {
          min: None,
          max: None,
        },
      )
      .with_default(Value::Integer(3))
      .secret(),
    ],
    AdditionalFields::Deny,
  );
  let error = invalid.validate_structure().expect_err("secret integer");
  assert_eq!(error.code(), "invalid_field");
  assert!(error.to_string().contains("retries"), "{error}");
  assert!(error.to_string().contains("string"), "{error}");
  // A nested mapping secret field is rejected too.
  let nested = schema(
    vec![
      FieldSchema::new(
        "tls",
        ValueSchema::Mapping {
          fields: vec![
            FieldSchema::new("enabled", ValueSchema::Bool)
              .with_default(Value::Bool(true))
              .secret(),
          ],
          additional: AdditionalFields::Deny,
        },
      )
      .with_default(Value::Mapping(Default::default()))
      .child_only(),
    ],
    AdditionalFields::Deny,
  );
  assert!(nested.validate_structure().is_err());
  // A secret on a non-string schema is rejected even before defaults are set.
  let field = FieldSchema::new("count", ValueSchema::Bool).secret();
  assert_eq!(
    field.validate_structure().expect_err("secret bool").code(),
    "invalid_field"
  );
  // A string secret is accepted.
  let valid = schema(
    vec![
      FieldSchema::new(
        "token",
        ValueSchema::String {
          min_len: None,
          max_len: None,
        },
      )
      .with_default(Value::String("default".into()))
      .secret(),
    ],
    AdditionalFields::Deny,
  );
  valid.validate_structure().expect("string secret is valid");
}

#[test]
fn placement_rules_allow_properties_for_scalars_only() {
  let scalar = FieldSchema::new(
    "name",
    ValueSchema::String {
      min_len: None,
      max_len: None,
    },
  )
  .with_default(Value::String(String::new()));
  assert_eq!(scalar.placement, FieldPlacement::Either);
  assert!(scalar.clone().property_only().validate_structure().is_ok());
  let child_only = FieldSchema::new(
    "name",
    ValueSchema::String {
      min_len: None,
      max_len: None,
    },
  )
  .with_default(Value::String(String::new()))
  .child_only();
  assert_eq!(child_only.placement, FieldPlacement::Child);
  let mapping = FieldSchema::new(
    "nested",
    ValueSchema::Mapping {
      fields: Vec::new(),
      additional: AdditionalFields::Allow,
    },
  )
  .with_default(Value::Mapping(Default::default()));
  assert_eq!(mapping.placement, FieldPlacement::Child);
  assert!(mapping.clone().validate_structure().is_ok());
  let mapping_property = FieldSchema {
    placement: FieldPlacement::Property,
    ..mapping.clone()
  };
  assert!(matches!(
    mapping_property.validate_structure(),
    Err(fibrae_config::SchemaError::InvalidPlacement { .. })
  ));
  let sequence_property = FieldSchema::new(
    "items",
    ValueSchema::Sequence {
      items: Box::new(ValueSchema::Any),
      min_len: None,
      max_len: None,
    },
  )
  .with_default(Value::Sequence(Vec::new()))
  .property_only();
  assert!(sequence_property.validate_structure().is_err());
}

#[test]
fn schema_validation_reports_type_range_length_and_unknown_fields() {
  let schema = schema(
    vec![
      FieldSchema::new(
        "name",
        ValueSchema::String {
          min_len: Some(2),
          max_len: None,
        },
      )
      .with_default(Value::String("ok".into())),
      FieldSchema::new(
        "count",
        ValueSchema::Integer {
          min: Some(0),
          max: None,
        },
      )
      .with_default(Value::Integer(0)),
    ],
    AdditionalFields::Deny,
  );
  let diagnostics = schema.validate(&Value::Mapping(fibrae_config::Mapping::from_pairs([
    ("name", Value::String("x".into())),
    ("count", Value::String("nope".into())),
    ("extra", Value::Null),
  ])));
  let codes: BTreeSet<&str> = diagnostics.iter().map(|d| d.code.as_str()).collect();
  assert!(codes.contains("range"), "{codes:?}");
  assert!(codes.contains("type"), "{codes:?}");
  assert!(codes.contains("unknown_field"), "{codes:?}");
  assert!(
    diagnostics.iter().all(|d| !d.message.contains("nope")),
    "diagnostics never echo values"
  );
}

#[test]
fn defaults_fill_missing_fields_recursively() {
  let schema = schema(
    vec![
      string_field("name", "demo"),
      FieldSchema::new(
        "nested",
        ValueSchema::Mapping {
          fields: vec![string_field("host", "localhost")],
          additional: AdditionalFields::Deny,
        },
      )
      .with_default(Value::Mapping(fibrae_config::Mapping::from_pairs([(
        "host",
        Value::String("default-host".into()),
      )])))
      .child_only(),
    ],
    AdditionalFields::Deny,
  );
  let value = Value::Mapping(fibrae_config::Mapping::from_pairs([(
    "nested",
    Value::Mapping(fibrae_config::Mapping::from_pairs([(
      "host",
      Value::String("explicit".into()),
    )])),
  )]));
  let with_defaults = schema.apply_defaults(&value);
  assert_eq!(
    with_defaults.get(&fibrae_config::ConfigPath::key("name")),
    Ok(&Value::String("demo".into()))
  );
  assert_eq!(
    with_defaults.get(&fibrae_config::ConfigPath::keys(["nested", "host"])),
    Ok(&Value::String("explicit".into()))
  );
  let defaults_only = schema.default_value();
  assert_eq!(
    defaults_only.get(&fibrae_config::ConfigPath::keys(["nested", "host"])),
    Ok(&Value::String("default-host".into()))
  );
}

#[test]
fn secret_masking_keeps_schema_configured_edges() {
  let default_mask = SecretMask::default();
  assert_eq!(default_mask.keep_prefix, 2);
  assert_eq!(default_mask.keep_suffix, 2);
  assert_eq!(default_mask.mask_len, 3);
  assert_eq!(default_mask.mask("hunter2"), "hu***r2");
  // Five characters is long enough to keep two at each end and one hidden.
  assert_eq!(default_mask.mask("abcde"), "ab***de");
  assert_eq!(default_mask.mask("abcd"), "***");
  assert_eq!(default_mask.mask(""), "***");
  // Masking counts Unicode scalar values, not bytes.
  assert_eq!(
    default_mask.mask("\u{4f60}\u{597d}\u{4e16}\u{754c}\u{4e86}"),
    "\u{4f60}\u{597d}***\u{754c}\u{4e86}"
  );
  assert_eq!(default_mask.mask("\u{4f60}\u{597d}"), "***");

  let custom = SecretMask {
    keep_prefix: 0,
    keep_suffix: 0,
    mask_len: 1,
  };
  assert_eq!(custom.mask("secret"), "*");
  assert!(custom.validate().is_ok());
  let invalid = SecretMask {
    keep_prefix: usize::MAX,
    keep_suffix: 1,
    mask_len: 1,
  };
  assert!(invalid.validate().is_err());
}

#[test]
fn masking_a_mapping_hides_only_secret_fields() {
  let schema = schema(
    vec![
      string_field("name", "demo"),
      FieldSchema::new(
        "token",
        ValueSchema::String {
          min_len: None,
          max_len: None,
        },
      )
      .with_default(Value::String("default-token".into()))
      .secret_with(SecretMask {
        keep_prefix: 1,
        keep_suffix: 1,
        mask_len: 2,
      }),
      FieldSchema::new(
        "nested",
        ValueSchema::Mapping {
          fields: vec![
            FieldSchema::new(
              "password",
              ValueSchema::String {
                min_len: None,
                max_len: None,
              },
            )
            .with_default(Value::String(String::new()))
            .secret(),
          ],
          additional: AdditionalFields::Allow,
        },
      )
      .with_default(Value::Mapping(Default::default()))
      .child_only(),
    ],
    AdditionalFields::Allow,
  );
  let value = Value::Mapping(fibrae_config::Mapping::from_pairs([
    ("name", Value::String("visible".into())),
    ("token", Value::String("supersecret".into())),
    (
      "nested",
      Value::Mapping(fibrae_config::Mapping::from_pairs([(
        "password",
        Value::String("hunter2".into()),
      )])),
    ),
  ]));
  let masked = schema.mask(&value);
  assert_eq!(
    masked.get(&fibrae_config::ConfigPath::key("name")),
    Ok(&Value::String("visible".into()))
  );
  assert_eq!(
    masked.get(&fibrae_config::ConfigPath::key("token")),
    Ok(&Value::String("s**t".into()))
  );
  assert_eq!(
    masked.get(&fibrae_config::ConfigPath::keys(["nested", "password"])),
    Ok(&Value::String("hu***r2".into()))
  );
  let rendered = format!("{masked:?}");
  assert!(!rendered.contains("supersecret"), "{rendered}");
  assert!(!rendered.contains("hunter2"), "{rendered}");
}

#[test]
fn form_metadata_and_additional_fields_policy_are_configurable() {
  let field = FieldSchema::new(
    "port",
    ValueSchema::Integer {
      min: None,
      max: None,
    },
  )
  .with_default(Value::Integer(1))
  .with_form(FormMeta {
    label: Some("Port".into()),
    help: Some("Listening port".into()),
    widget: Some("number".into()),
  });
  assert_eq!(field.form.label.as_deref(), Some("Port"));
  assert_eq!(field.form.help.as_deref(), Some("Listening port"));
  assert_eq!(field.form.widget.as_deref(), Some("number"));
  assert_eq!(field.documentation, None);
  assert!(FormMeta::default().label.is_none());

  let any_schema = schema(
    vec![string_field("name", "demo")],
    AdditionalFields::Schema(Box::new(ValueSchema::Integer {
      min: None,
      max: None,
    })),
  );
  let diagnostics = any_schema.validate(&Value::Mapping(fibrae_config::Mapping::from_pairs([(
    "extra",
    Value::String("not an integer".into()),
  )])));
  assert_eq!(diagnostics.len(), 1);
  assert_eq!(diagnostics[0].code, "type");
}

#[test]
fn schema_errors_are_stable() {
  let error = fibrae_config::SchemaError::InvalidPlacement {
    field: "nested".into(),
    message: "mapping fields are child-node only".into(),
  };
  assert_eq!(error.code(), "invalid_placement");
  assert!(error.to_string().contains("nested"));
  let error = fibrae_config::SchemaError::InvalidDefault {
    field: "port".into(),
    message: "default is outside the allowed range".into(),
  };
  assert_eq!(error.code(), "invalid_default");
}

#[cfg(feature = "serde")]
#[test]
fn plugin_ids_and_schemas_round_trip_through_serde_json() {
  let id: PluginId = serde_json::from_str("\"audio.filter.gain\"").expect("valid ID");
  assert_eq!(id.to_string(), "audio.filter.gain");
  assert!(serde_json::from_str::<PluginId>("\"Audio\"").is_err());
  assert_eq!(
    serde_json::to_string(&NodeKind::Dictionary).expect("serialize"),
    "\"dictionary\""
  );
  assert_eq!(
    serde_json::to_string(&fibrae_config::UpdateMode::InPlace).expect("serialize"),
    "\"in_place\""
  );
  let default_mode: fibrae_config::UpdateMode = serde_json::from_str("\"reload\"").expect("reload");
  assert_eq!(default_mode, fibrae_config::UpdateMode::Reload);

  let schema = schema(
    vec![
      FieldSchema::new(
        "port",
        ValueSchema::Integer {
          min: Some(1),
          max: Some(65535),
        },
      )
      .with_default(Value::Integer(8080)),
      FieldSchema::new(
        "token",
        ValueSchema::String {
          min_len: None,
          max_len: None,
        },
      )
      .with_default(Value::String(String::new()))
      .secret(),
    ],
    AdditionalFields::Deny,
  );
  let json = serde_json::to_string(&schema).expect("schema serializes");
  let decoded: PluginSchema = serde_json::from_str(&json).expect("schema deserializes");
  assert_eq!(decoded, schema);
  // A field without a default is rejected by serde: every field has a default.
  let missing_default = r#"{"name":"port","schema":{"type":"integer"}}"#;
  assert!(serde_json::from_str::<FieldSchema>(missing_default).is_err());
  let field_json = serde_json::to_string(&schema.fields[1]).expect("field serializes");
  assert!(field_json.contains("\"secret\":true"), "{field_json}");
}
