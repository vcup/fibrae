//! Conversion from format-neutral configuration values to generic ABI values.

use fibrae_abi::GenericValue;
use fibrae_config::{EffectiveConfiguration, Mapping, Value};

/// Convert a configuration value into the generic value crossing the provider
/// boundary.
pub fn generic_from_config(value: &Value) -> GenericValue {
  match value {
    Value::Null => GenericValue::Null,
    Value::Bool(flag) => GenericValue::Bool(*flag),
    Value::Integer(integer) => GenericValue::Integer(*integer),
    Value::Float(float) => GenericValue::Float(*float),
    Value::String(text) => GenericValue::String(text.clone()),
    Value::Sequence(items) => {
      GenericValue::Sequence(items.iter().map(generic_from_config).collect())
    }
    Value::Mapping(mapping) => GenericValue::Mapping(mapping_entries(mapping)),
  }
}

fn mapping_entries(mapping: &Mapping) -> Vec<(String, GenericValue)> {
  mapping
    .iter()
    .map(|(key, value)| (key.to_owned(), generic_from_config(value)))
    .collect()
}

/// Convert effective configuration into the generic value a provider
/// receives: a mapping for a singleton, a mapping from instance ID to value
/// for a dictionary, and an ordered sequence for an array.
pub fn generic_from_effective(effective: &EffectiveConfiguration) -> GenericValue {
  match effective {
    EffectiveConfiguration::Singleton(value) => generic_from_config(value),
    EffectiveConfiguration::Dictionary(instances) => GenericValue::Mapping(
      instances
        .iter()
        .map(|item| (item.instance.clone(), generic_from_config(&item.value)))
        .collect(),
    ),
    EffectiveConfiguration::Array(items) => {
      GenericValue::Sequence(items.iter().map(generic_from_config).collect())
    }
  }
}
