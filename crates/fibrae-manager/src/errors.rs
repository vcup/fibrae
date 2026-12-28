//! Manager errors and stable error codes.

use fibrae_config::ConfigError;
use fibrae_distribution::{DistributionError, ResolutionError};

/// Stable machine-readable manager error codes.
pub mod codes {
  /// Another manager operation is in progress.
  pub const BUSY: &str = "busy";
  /// Durable state changed since the preview.
  pub const STALE: &str = "stale";
  /// A package is not installed.
  pub const NOT_INSTALLED: &str = "not_installed";
  /// A reverse dependency blocks removal.
  pub const REVERSE_DEPENDENCY: &str = "reverse_dependency";
  /// A dependency is missing.
  pub const DEPENDENCY_MISSING: &str = "dependency_missing";
  /// A dependency conflicts.
  pub const DEPENDENCY_CONFLICT: &str = "dependency_conflict";
  /// A dependency cycle exists.
  pub const DEPENDENCY_CYCLE: &str = "dependency_cycle";
  /// Multiple sources offer the same ID/version.
  pub const AMBIGUOUS_CANDIDATE: &str = "ambiguous_candidate";
  /// Verification or trust denied the package.
  pub const POLICY_DENIED: &str = "policy_denied";
  /// The package ABI does not match.
  pub const ABI_MISMATCH: &str = "abi_mismatch";
  /// The artifact host rejected the load or release.
  pub const ARTIFACT: &str = "artifact";
  /// A configuration operation failed.
  pub const CONFIG: &str = "config";
  /// The requested operation is invalid.
  pub const INVALID_REQUEST: &str = "invalid_request";
  /// Durable state is corrupt.
  pub const CORRUPT_STATE: &str = "corrupt_state";
  /// Durable state or a journal needs operator recovery before it can be used.
  pub const RECOVERY_REQUIRED: &str = "recovery_required";
  /// Filesystem or locking failed.
  pub const IO: &str = "io";
}

/// Manager errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManagerError {
  /// Another operation is in progress.
  Busy,
  /// Durable state changed since the preview.
  Stale,
  /// A package is not installed.
  NotInstalled(String),
  /// A reverse dependency blocks removal.
  ReverseDependency(String),
  /// Dependency resolution failed.
  Dependency(ResolutionError),
  /// Verification or trust denied a package.
  PolicyDenied(String),
  /// The ABI does not match.
  AbiMismatch(String),
  /// The artifact host failed.
  Artifact(String),
  /// Configuration failed.
  Config(String),
  /// The request is invalid.
  InvalidRequest(String),
  /// Durable state is corrupt.
  CorruptState(String),
  /// Durable state or a journal needs operator recovery.
  RecoveryRequired(String),
  /// Filesystem or locking failed.
  Io(String),
}

impl ManagerError {
  /// Stable error code.
  pub fn code(&self) -> &'static str {
    match self {
      Self::Busy => codes::BUSY,
      Self::Stale => codes::STALE,
      Self::NotInstalled(_) => codes::NOT_INSTALLED,
      Self::ReverseDependency(_) => codes::REVERSE_DEPENDENCY,
      Self::Dependency(ResolutionError::Missing { .. }) => codes::DEPENDENCY_MISSING,
      Self::Dependency(ResolutionError::Conflict { .. }) => codes::DEPENDENCY_CONFLICT,
      Self::Dependency(ResolutionError::Cycle { .. }) => codes::DEPENDENCY_CYCLE,
      Self::Dependency(ResolutionError::Ambiguous { .. }) => codes::AMBIGUOUS_CANDIDATE,
      Self::PolicyDenied(_) => codes::POLICY_DENIED,
      Self::AbiMismatch(_) => codes::ABI_MISMATCH,
      Self::Artifact(_) => codes::ARTIFACT,
      Self::Config(_) => codes::CONFIG,
      Self::InvalidRequest(_) => codes::INVALID_REQUEST,
      Self::CorruptState(_) => codes::CORRUPT_STATE,
      Self::RecoveryRequired(_) => codes::RECOVERY_REQUIRED,
      Self::Io(_) => codes::IO,
    }
  }
}

impl std::fmt::Display for ManagerError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Busy => f.write_str("another manager operation is in progress"),
      Self::Stale => f.write_str("the operation was prepared against older durable state"),
      Self::NotInstalled(id) => write!(f, "package `{id}` is not installed"),
      Self::ReverseDependency(message) => write!(f, "reverse dependency blocks removal: {message}"),
      Self::Dependency(error) => write!(f, "dependency resolution failed: {error:?}"),
      Self::PolicyDenied(message) => write!(f, "package policy denied: {message}"),
      Self::AbiMismatch(message) => write!(f, "ABI mismatch: {message}"),
      Self::Artifact(message) => write!(f, "artifact host error: {message}"),
      Self::Config(message) => write!(f, "configuration error: {message}"),
      Self::InvalidRequest(message) => write!(f, "invalid request: {message}"),
      Self::CorruptState(message) => write!(f, "corrupt manager state: {message}"),
      Self::RecoveryRequired(message) => write!(f, "manager recovery required: {message}"),
      Self::Io(message) => write!(f, "manager I/O error: {message}"),
    }
  }
}

impl std::error::Error for ManagerError {}

impl From<DistributionError> for ManagerError {
  fn from(error: DistributionError) -> Self {
    match error {
      DistributionError::PolicyDenied(message) => Self::PolicyDenied(message),
      DistributionError::Signature(message) => Self::PolicyDenied(message),
      DistributionError::InvalidManifest(message) => Self::InvalidRequest(message),
      DistributionError::Payload(message) => Self::PolicyDenied(message),
      DistributionError::NotInstalled(message) => Self::NotInstalled(message),
      DistributionError::AlreadyInstalled(message) => Self::InvalidRequest(message),
      DistributionError::CurrentPackage(message) => Self::InvalidRequest(message),
      DistributionError::CorruptState(message) => Self::CorruptState(message),
      DistributionError::UnsupportedSource(message) => Self::InvalidRequest(message),
      DistributionError::Busy => Self::Busy,
      DistributionError::Io(message) => Self::Io(message),
    }
  }
}

impl From<ConfigError> for ManagerError {
  fn from(error: ConfigError) -> Self {
    Self::Config(error.to_string())
  }
}

impl From<ResolutionError> for ManagerError {
  fn from(error: ResolutionError) -> Self {
    Self::Dependency(error)
  }
}

impl From<fibrae_artifacts::ArtifactError> for ManagerError {
  fn from(error: fibrae_artifacts::ArtifactError) -> Self {
    match error {
      fibrae_artifacts::ArtifactError::AbiMismatch(message) => Self::AbiMismatch(message),
      fibrae_artifacts::ArtifactError::TrustDenied(message) => Self::PolicyDenied(message),
      other => Self::Artifact(other.to_string()),
    }
  }
}

impl From<fibrae_abi::AbiError> for ManagerError {
  fn from(error: fibrae_abi::AbiError) -> Self {
    match error {
      fibrae_abi::AbiError::AbiMismatch(message) => Self::AbiMismatch(message),
      other => Self::InvalidRequest(other.to_string()),
    }
  }
}
