//! Generic native artifact ABI identity and hook conventions.
//!
//! This crate is dependency-free and domain-neutral. A consumer ABI may wrap
//! these types with its own frozen C layouts and domain-specific validation.

use std::fmt;

/// Maximum length of an artifact identity in bytes.
pub const MAX_ARTIFACT_ID_LEN: usize = 128;

/// Optional artifact hook symbol resolved by a native host.
pub const INIT_SYMBOL: &[u8] = b"fibrae_artifact_init\0";

/// Optional deinitialization hook symbol resolved by a native host.
pub const DEINIT_SYMBOL: &[u8] = b"fibrae_artifact_deinit\0";

/// Stable artifact identity.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactId(String);

impl ArtifactId {
  /// Create an identity from a stable, path-safe ID.
  pub fn new(id: impl Into<String>) -> Result<Self, AbiError> {
    let id = id.into();
    if id.is_empty() {
      return Err(AbiError::InvalidId("artifact ID is empty".into()));
    }
    if id.len() > MAX_ARTIFACT_ID_LEN {
      return Err(AbiError::InvalidId(format!(
        "artifact ID is longer than {MAX_ARTIFACT_ID_LEN} bytes"
      )));
    }
    if id == "." || id == ".." {
      return Err(AbiError::InvalidId(
        "artifact ID must not be a path component".into(),
      ));
    }
    if id.trim() != id {
      return Err(AbiError::InvalidId(
        "artifact ID must not have leading or trailing whitespace".into(),
      ));
    }
    if !id
      .bytes()
      .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
      return Err(AbiError::InvalidId(
        "artifact ID may only contain ASCII letters, digits, '-', '_' and '.'".into(),
      ));
    }
    Ok(Self(id))
  }

  /// The stable ID string.
  pub fn as_str(&self) -> &str {
    &self.0
  }
}

impl std::str::FromStr for ArtifactId {
  type Err = AbiError;

  fn from_str(value: &str) -> Result<Self, Self::Err> {
    Self::new(value)
  }
}

impl fmt::Display for ArtifactId {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

/// Explicit ABI identity verified before initialization.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AbiDescriptor {
  /// ABI version understood by the host.
  pub version: u32,
  /// SDK/trait layout identity for the artifact interface.
  pub interface: String,
  /// Target architecture string the artifact was built for.
  pub target: String,
  /// Pointer width in bits.
  pub pointer_width: u16,
}

impl AbiDescriptor {
  /// The ABI version supported by this host build.
  pub const CURRENT: u32 = 1;

  /// Validate core ABI compatibility (version, target, pointer width).
  pub fn validate(&self) -> Result<(), AbiError> {
    if self.version != Self::CURRENT {
      return Err(AbiError::AbiMismatch(format!(
        "artifact ABI version {} does not match host ABI version {}",
        self.version,
        Self::CURRENT
      )));
    }
    if self.target != std::env::consts::ARCH {
      return Err(AbiError::AbiMismatch(format!(
        "artifact target `{}` does not match host `{}`",
        self.target,
        std::env::consts::ARCH
      )));
    }
    let host_pointer_width = usize::BITS as u16;
    if self.pointer_width != host_pointer_width {
      return Err(AbiError::AbiMismatch(format!(
        "artifact pointer width {} does not match host {}",
        self.pointer_width, host_pointer_width
      )));
    }
    Ok(())
  }

  /// Validate the declared interface identity in addition to core ABI fields.
  pub fn validate_interface(&self, expected: &str) -> Result<(), AbiError> {
    self.validate()?;
    if self.interface != expected {
      return Err(AbiError::AbiMismatch(format!(
        "artifact interface `{}` does not match expected `{expected}`",
        self.interface
      )));
    }
    Ok(())
  }
}

/// Generic ABI validation errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AbiError {
  /// The artifact identity is malformed.
  InvalidId(String),
  /// The artifact ABI does not match this host.
  AbiMismatch(String),
}

impl fmt::Display for AbiError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::InvalidId(message) => write!(f, "invalid artifact identity: {message}"),
      Self::AbiMismatch(message) => write!(f, "ABI mismatch: {message}"),
    }
  }
}

impl std::error::Error for AbiError {}
