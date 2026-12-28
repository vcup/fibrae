//! Blake3 hashes and canonical semantic hashing primitives.

use std::fmt;

use crate::{Mapping, Value};

/// Domain separator for secret digests. Raw secret text never enters a hash.
pub const SECRET_DOMAIN: &str = "fibrae.secret.v1";

/// Domain separator for canonical semantic hash input.
pub const SEMANTIC_DOMAIN: &str = "fibrae.semantic.v1";

/// Domain separator for source-set hash input.
pub const SOURCE_SET_DOMAIN: &str = "fibrae.source-set.v1";

/// A 32-byte blake3 digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hash([u8; 32]);

impl Hash {
  /// Hash raw bytes with blake3.
  pub fn of_bytes(bytes: &[u8]) -> Self {
    Self(*blake3::hash(bytes).as_bytes())
  }

  /// Wrap an existing digest.
  pub fn from_bytes(bytes: [u8; 32]) -> Self {
    Self(bytes)
  }

  /// The raw digest bytes.
  pub fn as_bytes(&self) -> &[u8; 32] {
    &self.0
  }

  /// The digest as 64 lowercase hexadecimal characters.
  pub fn to_hex(&self) -> String {
    let mut hex = String::with_capacity(64);
    for byte in self.0 {
      hex.push(HEX_DIGITS[(byte >> 4) as usize] as char);
      hex.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    hex
  }

  /// Parse a 64-character hexadecimal digest.
  pub fn from_hex(text: &str) -> Result<Self, HashError> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
      return Err(HashError::InvalidLength(bytes.len()));
    }
    let mut digest = [0u8; 32];
    for (index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
      let high = hex_digit(pair[0])?;
      let low = hex_digit(pair[1])?;
      digest[index] = (high << 4) | low;
    }
    Ok(Self(digest))
  }
}

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

fn hex_digit(byte: u8) -> Result<u8, HashError> {
  match byte {
    b'0'..=b'9' => Ok(byte - b'0'),
    b'a'..=b'f' => Ok(byte - b'a' + 10),
    _ => Err(HashError::InvalidDigit(byte as char)),
  }
}

impl fmt::Display for Hash {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str(&self.to_hex())
  }
}

/// Why a hexadecimal digest was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HashError {
  /// The text was not 64 characters long.
  InvalidLength(usize),
  /// The text contained a non-lowercase-hex character.
  InvalidDigit(char),
}

impl HashError {
  /// Stable machine-readable code.
  pub fn code(&self) -> &'static str {
    match self {
      Self::InvalidLength(_) => "invalid_length",
      Self::InvalidDigit(_) => "invalid_digit",
    }
  }
}

impl fmt::Display for HashError {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::InvalidLength(length) => {
        write!(
          formatter,
          "hash must be 64 hexadecimal characters, got {length}"
        )
      }
      Self::InvalidDigit(character) => {
        write!(
          formatter,
          "invalid hexadecimal character `{character}` in hash"
        )
      }
    }
  }
}

impl std::error::Error for HashError {}

#[cfg(feature = "serde")]
impl serde::Serialize for Hash {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&self.to_hex())
  }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Hash {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    let text = <String as serde::Deserialize>::deserialize(deserializer)?;
    Self::from_hex(&text).map_err(serde::de::Error::custom)
  }
}

/// The domain-separated blake3 digest of a secret string.
///
/// The digest is derived with [`SECRET_DOMAIN`], so it cannot be confused
/// with the hash of the raw text and never exposes the text itself.
pub fn hash_secret(value: &str) -> Hash {
  let mut hasher = blake3::Hasher::new_derive_key(SECRET_DOMAIN);
  hasher.update(value.as_bytes());
  Hash(*hasher.finalize().as_bytes())
}

/// A streaming canonical hash input for semantic configuration hashes.
///
/// Every item is length-prefixed and tagged, mappings are hashed in sorted key
/// order, and sequences preserve order. Secret values must be added through
/// [`SemanticHasher::secret`], which hashes a domain-separated digest rather
/// than the raw text.
#[derive(Clone)]
pub struct SemanticHasher {
  hasher: blake3::Hasher,
}

impl Default for SemanticHasher {
  fn default() -> Self {
    Self::new()
  }
}

impl SemanticHasher {
  /// Start a semantic hash input in the semantic domain.
  pub fn new() -> Self {
    Self {
      hasher: blake3::Hasher::new_derive_key(SEMANTIC_DOMAIN),
    }
  }

  /// Add a tagged byte string.
  pub fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
    self.hasher.update(&(bytes.len() as u64).to_le_bytes());
    self.hasher.update(bytes);
    self
  }

  /// Add a tagged string.
  pub fn string(&mut self, value: &str) -> &mut Self {
    self.hasher.update(b"s");
    self.bytes(value.as_bytes())
  }

  /// Add an unsigned integer.
  pub fn integer(&mut self, value: u64) -> &mut Self {
    self.hasher.update(b"n");
    self.hasher.update(&value.to_le_bytes());
    self
  }

  /// Add a canonical generic value.
  ///
  /// Mapping keys are hashed in sorted byte order; sequence order is
  /// preserved. Values added here are treated as non-secret.
  pub fn value(&mut self, value: &Value) -> &mut Self {
    match value {
      Value::Null => {
        self.hasher.update(b"0");
      }
      Value::Bool(flag) => {
        self.hasher.update(b"b");
        self.hasher.update(&[u8::from(*flag)]);
      }
      Value::Integer(number) => {
        self.hasher.update(b"i");
        self.hasher.update(&number.to_le_bytes());
      }
      Value::Float(number) => {
        self.hasher.update(b"f");
        self.hasher.update(&number.to_bits().to_le_bytes());
      }
      Value::String(text) => {
        self.hasher.update(b"s");
        self.bytes(text.as_bytes());
      }
      Value::Sequence(values) => {
        self.hasher.update(b"[");
        self.hasher.update(&(values.len() as u64).to_le_bytes());
        for value in values {
          self.value(value);
        }
      }
      Value::Mapping(mapping) => {
        self.hasher.update(b"{");
        self.hasher.update(&(mapping.len() as u64).to_le_bytes());
        for (key, value) in sorted_entries(mapping) {
          self.bytes(key.as_bytes());
          self.value(value);
        }
      }
    }
    self
  }

  /// Add a secret string as a domain-separated digest, never as raw text.
  pub fn secret(&mut self, value: &str) -> &mut Self {
    self.hasher.update(b"!".as_slice());
    self.hasher.update(hash_secret(value).as_bytes());
    self
  }

  /// Finish the hash.
  pub fn finish(self) -> Hash {
    Hash(*self.hasher.finalize().as_bytes())
  }
}

fn sorted_entries(mapping: &Mapping) -> Vec<(&str, &Value)> {
  let mut entries: Vec<(&str, &Value)> = mapping.iter().collect();
  entries.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
  entries
}

/// Canonical hash of a non-secret generic value.
pub fn hash_value(value: &Value) -> Hash {
  let mut hasher = SemanticHasher::new();
  hasher.value(value);
  hasher.finish()
}
