//! Hashes, secret views, and diagnostics.

#![expect(clippy::expect_used, reason = "tests assert on fixture data")]

use std::path::PathBuf;

use fibrae_config::{
  AdditionalFields, ConfigPath, Diagnostic, FieldSchema, Hash, PluginId, PluginSchema, SecretView,
  SemanticHasher, Span, Value, ValueSchema, codes, hash_secret, hash_value,
};

fn secret_schema() -> PluginSchema {
  PluginSchema::new(
    vec![
      FieldSchema::new(
        "token",
        ValueSchema::String {
          min_len: None,
          max_len: None,
        },
      )
      .with_default(Value::String(String::new()))
      .secret(),
      FieldSchema::new(
        "name",
        ValueSchema::String {
          min_len: None,
          max_len: None,
        },
      )
      .with_default(Value::String(String::new())),
    ],
    AdditionalFields::Deny,
  )
}

#[test]
fn hash_is_32_bytes_and_64_lowercase_hex() {
  let hash = Hash::of_bytes(b"fibrae");
  assert_eq!(hash.as_bytes().len(), 32);
  let hex = hash.to_hex();
  assert_eq!(hex.len(), 64);
  assert!(
    hex
      .chars()
      .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character))
  );
  assert_eq!(hash.to_string(), hex);
  assert_eq!(Hash::from_hex(&hex).expect("round trip"), hash);
  assert_eq!(Hash::of_bytes(b"fibrae"), hash);
  assert_ne!(Hash::of_bytes(b"fibrae"), Hash::of_bytes(b"fibra"));
  assert!(Hash::from_hex("zz").is_err());
  assert!(Hash::from_hex(&"0".repeat(63)).is_err());
  assert!(Hash::from_hex(&"A".repeat(64)).is_err());
  // Hash is usable as a map key and orders deterministically.
  let mut set = std::collections::BTreeSet::new();
  set.insert(Hash::of_bytes(b"b"));
  set.insert(Hash::of_bytes(b"a"));
  assert_eq!(set.len(), 2);
}

#[test]
fn semantic_hash_is_order_independent_for_mapping_keys_and_order_sensitive_for_sequences() {
  let left = Value::Mapping(fibrae_config::Mapping::from_pairs([
    ("a", Value::Integer(1)),
    ("b", Value::Integer(2)),
  ]));
  let right = Value::Mapping(fibrae_config::Mapping::from_pairs([
    ("b", Value::Integer(2)),
    ("a", Value::Integer(1)),
  ]));
  assert_eq!(hash_value(&left), hash_value(&right));

  let sequence_left = Value::Sequence(vec![Value::Integer(1), Value::Integer(2)]);
  let sequence_right = Value::Sequence(vec![Value::Integer(2), Value::Integer(1)]);
  assert_ne!(hash_value(&sequence_left), hash_value(&sequence_right));
  assert_ne!(hash_value(&left), hash_value(&sequence_left));
  assert_ne!(
    hash_value(&Value::String("1".into())),
    hash_value(&Value::Integer(1))
  );
}

#[test]
fn secret_values_are_hashed_as_domain_separated_digests() {
  let secret = hash_secret("hunter2");
  assert_ne!(secret, Hash::of_bytes(b"hunter2"));
  assert!(!secret.to_hex().contains("hunter2"));
  assert_eq!(secret, hash_secret("hunter2"));
  assert_ne!(secret, hash_secret("hunter3"));

  let mut plain = SemanticHasher::new();
  plain.string("hunter2");
  let plain = plain.finish();
  let mut masked = SemanticHasher::new();
  masked.secret("hunter2");
  let masked = masked.finish();
  assert_ne!(plain, masked);

  // The same semantic input hashes identically, and a secret change changes it.
  let mut first = SemanticHasher::new();
  first.secret("hunter2").integer(1);
  let mut second = SemanticHasher::new();
  second.secret("hunter2").integer(1);
  assert_eq!(first.finish(), second.finish());
  let mut third = SemanticHasher::new();
  third.secret("hunter3").integer(1);
  assert_ne!(masked, third.finish());
}

#[test]
fn secret_view_masks_by_default_and_reveals_only_on_request() {
  let schema = secret_schema();
  let value = Value::Mapping(fibrae_config::Mapping::from_pairs([
    ("token", Value::String("hunter2".into())),
    ("name", Value::String("demo".into())),
  ]));
  let masked = schema.view(&value, false);
  assert!(!masked.is_revealed());
  assert_eq!(
    masked.masked_value().get(&ConfigPath::key("token")),
    Ok(&Value::String("hu***r2".into()))
  );
  assert_eq!(
    masked.masked_value().get(&ConfigPath::key("name")),
    Ok(&Value::String("demo".into()))
  );
  assert!(masked.revealed_value().is_none());
  let rendered = format!("{masked:?} {masked}");
  assert!(!rendered.contains("hunter2"), "{rendered}");

  let revealed = schema.view(&value, true);
  assert!(revealed.is_revealed());
  assert_eq!(
    revealed
      .revealed_value()
      .and_then(|value| value.get(&ConfigPath::key("token")).ok()),
    Some(&Value::String("hunter2".into()))
  );
  let debug = format!("{revealed:?}");
  assert!(!debug.contains("hunter2"), "{debug}");
  assert_eq!(
    revealed
      .clone()
      .into_revealed()
      .and_then(|value| value.get(&ConfigPath::key("token")).ok().cloned()),
    Some(Value::String("hunter2".into()))
  );
  assert!(masked.into_masked().get(&ConfigPath::key("token")).is_ok());
  let bare = SecretView::masked(Value::String("***".into()));
  assert!(!bare.is_revealed());
}

#[test]
fn diagnostics_carry_file_span_path_plugin_id_and_severity() {
  let plugin_id = PluginId::parse("audio.filter.gain").expect("valid");
  let diagnostic = Diagnostic::error(
    codes::FIELD,
    ConfigPath::key("gain"),
    "unknown field `gain`",
  )
  .with_file(PathBuf::from("/etc/fibrae/audio.kdl"))
  .with_span(Span { start: 10, end: 20 })
  .with_plugin_id(plugin_id.clone());
  assert_eq!(diagnostic.code, "field");
  assert_eq!(
    diagnostic.file,
    Some(PathBuf::from("/etc/fibrae/audio.kdl"))
  );
  assert_eq!(diagnostic.span, Some(Span { start: 10, end: 20 }));
  assert_eq!(diagnostic.path, ConfigPath::key("gain"));
  assert_eq!(diagnostic.plugin_id, Some(plugin_id));
  assert_eq!(diagnostic.severity, fibrae_config::Severity::Error);
  let warning = Diagnostic::warning(codes::CYCLE, ConfigPath::empty(), "include cycle skipped");
  assert_eq!(warning.severity, fibrae_config::Severity::Warning);
  assert_eq!(warning.file, None);
  // Diagnostics never carry secret values.
  let message = diagnostic.message.clone();
  assert!(!message.contains("hunter2"));
}

#[test]
fn stable_diagnostic_codes_cover_new_configuration_errors() {
  let codes = [
    codes::REQUIRED,
    codes::TYPE,
    codes::UNKNOWN_FIELD,
    codes::RANGE,
    codes::LENGTH,
    codes::VERSION,
    codes::INCLUDE,
    codes::CYCLE,
    codes::NAMESPACE,
    codes::NODE_KIND,
    codes::INSTANCE,
    codes::FIELD,
    codes::BOTH_FORMS,
    codes::SECRET,
    codes::MISSING_FILE,
    codes::DEPTH,
    codes::PLACEHOLDER,
    codes::INVALID_EDIT,
  ];
  let unique: std::collections::BTreeSet<&str> = codes.into_iter().collect();
  assert_eq!(unique.len(), codes.len(), "codes are unique");
  assert!(codes.contains(&"version"));
  assert!(codes.contains(&"both_forms"));
  assert!(codes.contains(&"placeholder"));
}

#[cfg(feature = "serde")]
#[test]
fn hash_and_diagnostics_round_trip_through_serde_json() {
  let hash = Hash::of_bytes(b"fibrae");
  let json = serde_json::to_string(&hash).expect("hash serializes");
  assert_eq!(json, format!("\"{}\"", hash.to_hex()));
  let decoded: Hash = serde_json::from_str(&json).expect("hash deserializes");
  assert_eq!(decoded, hash);
  assert!(serde_json::from_str::<Hash>("\"not-a-hash\"").is_err());

  let diagnostic = Diagnostic::error(codes::TYPE, ConfigPath::key("port"), "expected integer")
    .with_file("/tmp/config.kdl")
    .with_span(Span { start: 0, end: 4 })
    .with_plugin_id(PluginId::parse("webui").expect("valid"));
  let json = serde_json::to_string(&diagnostic).expect("diagnostic serializes");
  let decoded: Diagnostic = serde_json::from_str(&json).expect("diagnostic deserializes");
  assert_eq!(decoded, diagnostic);
  // Older diagnostics without the new optional fields still deserialize.
  let legacy: Diagnostic = serde_json::from_str(
    "{\"code\":\"type\",\"message\":\"expected integer\",\"path\":{\"segments\":[{\"Key\":\"port\"}]},\"severity\":\"Error\"}",
  )
  .expect("legacy diagnostic deserializes");
  assert_eq!(legacy.file, None);
  assert_eq!(legacy.plugin_id, None);
}
