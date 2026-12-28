//! Serde helpers for ABI types that do not implement serde themselves.

/// Serialize an `ArtifactId` as its stable string.
pub mod artifact_id {
  use fibrae_abi::ArtifactId;
  use serde::{Deserialize, Deserializer, Serializer};

  /// Serialize the artifact ID string.
  pub fn serialize<S: Serializer>(value: &ArtifactId, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(value.as_str())
  }

  /// Deserialize and validate an artifact ID string.
  pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ArtifactId, D::Error> {
    let text = String::deserialize(deserializer)?;
    ArtifactId::new(text).map_err(serde::de::Error::custom)
  }
}

/// Serialize an optional `ArtifactId`.
pub mod artifact_id_option {
  use fibrae_abi::ArtifactId;
  use serde::{Deserialize, Deserializer, Serializer};

  /// Serialize an optional artifact ID string.
  pub fn serialize<S: Serializer>(
    value: &Option<ArtifactId>,
    serializer: S,
  ) -> Result<S::Ok, S::Error> {
    match value {
      Some(id) => serializer.serialize_some(id.as_str()),
      None => serializer.serialize_none(),
    }
  }

  /// Deserialize an optional artifact ID string.
  pub fn deserialize<'de, D: Deserializer<'de>>(
    deserializer: D,
  ) -> Result<Option<ArtifactId>, D::Error> {
    let text = Option::<String>::deserialize(deserializer)?;
    match text {
      Some(text) => ArtifactId::new(text)
        .map(Some)
        .map_err(serde::de::Error::custom),
      None => Ok(None),
    }
  }
}
