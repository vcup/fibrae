//! Generic configuration value encoding across the provider ABI.

#![expect(clippy::expect_used, reason = "test assertions use expect")]

use fibrae_abi::{AbiError, GenericValue, decode_generic, encode_generic};

#[test]
fn generic_values_round_trip_through_the_canonical_encoding() {
  let values = [
    GenericValue::Null,
    GenericValue::Bool(true),
    GenericValue::Bool(false),
    GenericValue::Integer(0),
    GenericValue::Integer(-7),
    GenericValue::Integer(i64::MIN),
    GenericValue::Integer(i64::MAX),
    GenericValue::Float(1.5),
    GenericValue::Float(f64::INFINITY),
    GenericValue::String(String::new()),
    GenericValue::String("hello".to_owned()),
    GenericValue::Sequence(Vec::new()),
    GenericValue::Sequence(vec![
      GenericValue::Integer(1),
      GenericValue::String("two".to_owned()),
      GenericValue::Null,
    ]),
    GenericValue::Mapping(Vec::new()),
    GenericValue::Mapping(vec![
      ("alpha".to_owned(), GenericValue::Bool(true)),
      ("beta".to_owned(), GenericValue::Float(2.25)),
      (
        "nested".to_owned(),
        GenericValue::Mapping(vec![(
          "list".to_owned(),
          GenericValue::Sequence(vec![GenericValue::Integer(9)]),
        )]),
      ),
    ]),
  ];
  for value in values {
    let encoded = encode_generic(&value);
    let decoded = decode_generic(&encoded).expect("round trip");
    assert_eq!(decoded, value);
  }
}

#[test]
fn mapping_order_is_preserved_in_the_encoding() {
  let first = GenericValue::Mapping(vec![
    ("z".to_owned(), GenericValue::Integer(1)),
    ("a".to_owned(), GenericValue::Integer(2)),
  ]);
  let second = GenericValue::Mapping(vec![
    ("a".to_owned(), GenericValue::Integer(2)),
    ("z".to_owned(), GenericValue::Integer(1)),
  ]);
  assert_eq!(
    decode_generic(&encode_generic(&first)).expect("decode"),
    first
  );
  assert_ne!(encode_generic(&first), encode_generic(&second));
}

#[test]
fn malformed_encodings_are_rejected_as_invalid_values() {
  let complete = encode_generic(&GenericValue::Sequence(vec![GenericValue::Integer(1)]));
  let mut truncated = complete.clone();
  truncated.pop();
  let mut trailing = complete.clone();
  trailing.push(0);
  let mut bad_tag = complete.clone();
  bad_tag[0] = 0xff;
  let mut bad_utf8 = Vec::new();
  bad_utf8.push(4);
  bad_utf8.extend_from_slice(&2u32.to_le_bytes());
  bad_utf8.extend_from_slice(&[0xff, 0xfe]);
  for bytes in [truncated, trailing, bad_tag, bad_utf8] {
    assert!(
      matches!(decode_generic(&bytes), Err(AbiError::InvalidValue(_))),
      "{bytes:?}"
    );
  }
}

#[test]
fn decoding_an_empty_slice_is_an_invalid_value() {
  assert!(matches!(
    decode_generic(&[]),
    Err(AbiError::InvalidValue(_))
  ));
}

#[test]
fn encoding_is_deterministic_for_equal_values() {
  let value = GenericValue::Mapping(vec![(
    "k".to_owned(),
    GenericValue::Sequence(vec![GenericValue::Integer(3), GenericValue::Bool(false)]),
  )]);
  assert_eq!(encode_generic(&value), encode_generic(&value.clone()));
}
