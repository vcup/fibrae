//! Signed package manifests, verification, sources, and an immutable installed-package store.
//!
//! This crate never loads native code. A package is a directory containing a
//! strict `manifest.json`, a detached `manifest.sig`, and one payload file.
//! The manifest bytes are signed exactly as stored; verification never
//! reserializes them. Signatures establish provenance and integrity, not
//! safety or sandboxing. Package files must be regular files: symlinked
//! manifests, signatures, and payloads, and payload paths that are not files,
//! are rejected with a policy denial. Remote sources are reached only through
//! an injected [`SourceFetcher`]; this crate contains no network client.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use fibrae_abi::{AbiDescriptor, ArtifactId};
use fibrae_config::{NodeKind, PluginDependency, PluginId, PluginSchema, UpdateMode};
use ring::signature::{self, Ed25519KeyPair, KeyPair};
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};

/// Current manifest schema version.
pub const SCHEMA_VERSION: u32 = 2;

/// The manifest file name.
pub const MANIFEST_FILE: &str = "manifest.json";

/// The detached signature file name.
pub const SIGNATURE_FILE: &str = "manifest.sig";

/// A package manifest as stored. Unknown fields are rejected.
///
/// One artifact may contain several plugins. Each plugin carries its own
/// schema, provider entry, dependencies, conflicts, and configuration update
/// mode; the artifact-level fields describe the payload and its package
/// dependencies.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
  /// Schema version; must equal [`SCHEMA_VERSION`].
  pub schema_version: u32,
  /// Artifact identity.
  pub id: String,
  /// Artifact version.
  pub version: Version,
  /// ABI descriptor the payload expects.
  pub abi: AbiDescriptor,
  /// Required dependencies.
  #[serde(default)]
  pub dependencies: Vec<Dependency>,
  /// Conflicting artifact IDs.
  ///
  /// [`resolve`] rejects a selection that includes a manifest declaring a
  /// conflict with a selected or root artifact ID, including a self-conflict.
  #[serde(default)]
  pub conflicts: Vec<String>,
  /// Payload file name relative to the package directory.
  pub payload: Payload,
  /// Optional display metadata.
  #[serde(default)]
  pub metadata: Metadata,
  /// Plugins provided by the payload, in declaration order.
  pub plugins: Vec<PluginManifest>,
}

/// One plugin provided by an artifact.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginManifest {
  /// Plugin ID: a dot-separated namespace path.
  pub id: PluginId,
  /// How plugin nodes declare instances in configuration.
  pub node_kind: NodeKind,
  /// Provider entry symbol name in the payload. Opaque to fibrae.
  pub provider_entry: String,
  /// Configuration schema owned by the plugin author.
  pub schema: PluginSchema,
  /// Required plugin dependencies, by plugin ID.
  #[serde(default)]
  pub dependencies: Vec<PluginDependency>,
  /// Conflicting plugin IDs.
  #[serde(default)]
  pub conflicts: Vec<PluginId>,
  /// How configuration changes are applied; defaults to [`UpdateMode::Reload`].
  #[serde(default)]
  pub update_mode: UpdateMode,
}

/// One package dependency.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
  /// Dependency artifact ID.
  pub id: String,
  /// Semver requirement.
  pub requirement: String,
}

/// Payload identity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Payload {
  /// File name, a single path component.
  pub file: String,
  /// blake3 digest in lowercase hex.
  pub digest: String,
  /// Payload size in bytes.
  pub size: u64,
}

/// Optional display metadata.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
  /// Human-readable display name.
  #[serde(default)]
  pub display_name: Option<String>,
  /// Human-readable description.
  #[serde(default)]
  pub description: Option<String>,
}

/// A detached Ed25519 signature.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureFile {
  /// Signature algorithm; only `ed25519` is accepted.
  pub algorithm: String,
  /// Public key, base64.
  pub public_key: String,
  /// Key identity: blake3 of the public key bytes, hex.
  pub key_id: String,
  /// Signature over the exact manifest bytes, base64.
  pub signature: String,
}

/// A trusted signer key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey {
  /// Public key bytes, base64.
  pub public_key: String,
  /// Human-readable label.
  #[serde(default)]
  pub label: Option<String>,
}

/// Trust policy for package verification.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustPolicy {
  /// Trusted Ed25519 public keys. Verification requires one of these keys.
  pub trusted_keys: Vec<TrustedKey>,
  /// Allow an unsigned package. Only honored when explicitly set by the
  /// embedding application's policy.
  pub allow_unsigned: bool,
}

impl TrustPolicy {
  /// A policy that requires a signature from one of the trusted keys.
  pub fn signed(keys: Vec<TrustedKey>) -> Self {
    Self {
      trusted_keys: keys,
      allow_unsigned: false,
    }
  }

  /// A policy that allows unsigned local packages, explicitly opted into.
  /// It still rejects invalid signatures and signatures from untrusted keys.
  pub fn local_unsigned() -> Self {
    Self {
      trusted_keys: Vec::new(),
      allow_unsigned: true,
    }
  }
}

/// Signature verification outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureStatus {
  /// A valid signature from a trusted key.
  Trusted,
  /// A valid signature from an untrusted key.
  Untrusted,
  /// No signature file.
  Unsigned,
  /// A signature file that did not verify.
  Invalid,
}

/// Policy decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyDecision {
  /// The package may be installed.
  Allowed,
  /// The package must be rejected.
  Denied,
}

/// Machine-readable verification report.
#[derive(Clone, Debug, PartialEq)]
pub struct VerificationReport {
  /// Signature status.
  pub signature: SignatureStatus,
  /// Trusted key label, when the signature verified against a trusted key.
  pub signer: Option<String>,
  /// Key identity, when a signature file was parsed.
  pub key_id: Option<String>,
  /// Manifest blake3 digest.
  pub manifest_digest: String,
  /// Payload blake3 digest.
  pub payload_digest: String,
  /// Whether the payload digest matched the manifest.
  pub digest_ok: bool,
  /// Whether the payload size matched the manifest.
  pub size_ok: bool,
  /// Whether the declared ABI matches this host.
  pub abi_ok: bool,
  /// Policy result.
  pub policy: PolicyDecision,
  /// Human-readable reasons for a denial.
  pub reasons: Vec<String>,
}

impl VerificationReport {
  /// Whether every check passed and policy allowed the package.
  pub fn allowed(&self) -> bool {
    self.policy == PolicyDecision::Allowed
  }
}

/// A source location for a package.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PackageSource {
  /// A package directory containing manifest, signature, and payload.
  Directory {
    /// Absolute or host-relative path.
    path: PathBuf,
  },
  /// A local directory registry of package directories.
  LocalRegistry {
    /// Registry root.
    root: PathBuf,
  },
  /// A remote locator handed to an injected fetcher.
  Remote {
    /// Locator string.
    locator: String,
  },
}

/// An available package and its source.
#[derive(Clone, Debug, PartialEq)]
pub struct Candidate {
  /// Where it came from.
  pub source: PackageSource,
  /// Parsed manifest.
  pub manifest: Manifest,
  /// Package directory. Present for local candidates and for candidates
  /// fetched through [`Sources::fetch`], [`Sources::scan_remote`], or
  /// [`Sources::fetch_verified`].
  pub directory: Option<PathBuf>,
  /// Verification report, when verification ran. Fetched-but-unverified
  /// candidates carry `None`.
  pub report: Option<VerificationReport>,
}

/// Errors from distribution operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DistributionError {
  /// Manifest parsing or validation failed.
  InvalidManifest(String),
  /// Signature verification failed.
  Signature(String),
  /// Policy rejected the package, for example an untrusted signature or a
  /// symlinked package file.
  PolicyDenied(String),
  /// Payload verification failed.
  Payload(String),
  /// The source kind needs an injected fetcher.
  UnsupportedSource(String),
  /// The package is already installed.
  AlreadyInstalled(String),
  /// The package is not installed.
  NotInstalled(String),
  /// The package is current and cannot be removed.
  ///
  /// The package store does not track activation or the selected current
  /// version, and [`PackageStore::remove`] performs no current-version guard;
  /// the manager enforces that guard before calling removal and maps this
  /// variant to its own `current_package` error if a caller supplies it.
  CurrentPackage(String),
  /// A filesystem operation failed.
  Io(String),
  /// Stored state was corrupt or unreadable.
  CorruptState(String),
  /// Another store operation is in progress.
  Busy,
}

impl DistributionError {
  /// Stable error code.
  pub fn code(&self) -> &'static str {
    match self {
      Self::InvalidManifest(_) => "invalid_manifest",
      Self::Signature(_) => "signature",
      Self::PolicyDenied(_) => "policy_denied",
      Self::Payload(_) => "payload",
      Self::UnsupportedSource(_) => "unsupported_source",
      Self::AlreadyInstalled(_) => "already_installed",
      Self::NotInstalled(_) => "not_installed",
      Self::CurrentPackage(_) => "current_package",
      Self::Io(_) => "io",
      Self::CorruptState(_) => "corrupt_state",
      Self::Busy => "busy",
    }
  }
}

impl std::fmt::Display for DistributionError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::InvalidManifest(message) => write!(f, "invalid package manifest: {message}"),
      Self::Signature(message) => write!(f, "package signature error: {message}"),
      Self::PolicyDenied(message) => write!(f, "package policy denied: {message}"),
      Self::Payload(message) => write!(f, "package payload error: {message}"),
      Self::UnsupportedSource(message) => write!(f, "unsupported package source: {message}"),
      Self::AlreadyInstalled(message) => write!(f, "package already installed: {message}"),
      Self::NotInstalled(message) => write!(f, "package not installed: {message}"),
      Self::CurrentPackage(message) => write!(f, "package is current: {message}"),
      Self::Io(message) => write!(f, "package store I/O error: {message}"),
      Self::CorruptState(message) => write!(f, "corrupt package store state: {message}"),
      Self::Busy => f.write_str("package store is busy"),
    }
  }
}

impl std::error::Error for DistributionError {}

/// An injected source fetcher for non-local sources.
pub trait SourceFetcher: Send + Sync {
  /// Fetch a remote package into `destination` and return `destination`.
  ///
  /// `destination` is a fresh directory created by the caller. The fetcher must
  /// write `manifest.json`, the payload, and an optional `manifest.sig` directly
  /// into it and return that same directory. The caller owns the directory after
  /// a successful fetch; see [`Sources::fetch`] for the lifecycle.
  fn fetch(&self, locator: &str, destination: &Path) -> Result<PathBuf, DistributionError>;
}

/// Compute the lowercase hex blake3 digest of bytes.
pub fn digest_bytes(bytes: &[u8]) -> String {
  blake3::hash(bytes).to_hex().to_string()
}

/// Key identity for an Ed25519 public key.
pub fn key_id(public_key: &[u8]) -> String {
  digest_bytes(public_key)
}

/// Parse and structurally validate a manifest.
///
/// Version 2 manifests must list at least one plugin. Each plugin ID must be
/// unique within the manifest, each provider entry must be a non-empty symbol
/// name, each plugin schema must be structurally valid, and each plugin
/// dependency must carry a valid plugin ID and semver requirement. Artifact
/// IDs, payload fields, artifact dependencies, and artifact conflicts keep
/// their existing checks.
pub fn parse_manifest(bytes: &[u8]) -> Result<Manifest, DistributionError> {
  let manifest: Manifest = serde_json::from_slice(bytes)
    .map_err(|error| DistributionError::InvalidManifest(error.to_string()))?;
  if manifest.schema_version != SCHEMA_VERSION {
    return Err(DistributionError::InvalidManifest(format!(
      "unsupported manifest schema version {}",
      manifest.schema_version
    )));
  }
  ArtifactId::new(manifest.id.clone())
    .map_err(|error| DistributionError::InvalidManifest(error.to_string()))?;
  if manifest.plugins.is_empty() {
    return Err(DistributionError::InvalidManifest(
      "package declares no plugins".into(),
    ));
  }
  if !is_safe_component(&manifest.payload.file) {
    return Err(DistributionError::InvalidManifest(
      "payload file must be a single safe path component".into(),
    ));
  }
  if manifest.payload.digest.len() != 64
    || !manifest
      .payload
      .digest
      .bytes()
      .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
  {
    return Err(DistributionError::InvalidManifest(
      "payload digest must be 64 lowercase hexadecimal characters".into(),
    ));
  }
  for dependency in &manifest.dependencies {
    ArtifactId::new(dependency.id.clone())
      .map_err(|error| DistributionError::InvalidManifest(error.to_string()))?;
    VersionReq::parse(&dependency.requirement).map_err(|error| {
      DistributionError::InvalidManifest(format!("dependency requirement: {error}"))
    })?;
  }
  for conflict in &manifest.conflicts {
    ArtifactId::new(conflict.clone())
      .map_err(|error| DistributionError::InvalidManifest(error.to_string()))?;
  }
  let mut plugin_ids = BTreeSet::new();
  for plugin in &manifest.plugins {
    if !plugin_ids.insert(plugin.id.clone()) {
      return Err(DistributionError::InvalidManifest(format!(
        "duplicate plugin ID `{}`",
        plugin.id
      )));
    }
    if plugin.provider_entry.trim().is_empty() {
      return Err(DistributionError::InvalidManifest(format!(
        "plugin `{}` declares an empty provider entry",
        plugin.id
      )));
    }
    plugin.schema.validate_structure().map_err(|error| {
      DistributionError::InvalidManifest(format!(
        "plugin `{}` has an invalid schema: {error}",
        plugin.id
      ))
    })?;
    for dependency in &plugin.dependencies {
      VersionReq::parse(&dependency.requirement).map_err(|error| {
        DistributionError::InvalidManifest(format!(
          "plugin `{}` dependency `{}` has an invalid requirement: {error}",
          plugin.id, dependency.id
        ))
      })?;
    }
  }
  Ok(manifest)
}

/// Whether a file name is a single safe path component.
pub fn is_safe_component(name: &str) -> bool {
  !name.is_empty()
    && name != "."
    && name != ".."
    && !name.contains(['/', '\\', '\0'])
    && !name.chars().any(char::is_control)
}

/// Ensure a package file is a regular file rather than a symlink or directory.
///
/// Returns `false` when the path does not exist so callers can keep their
/// existing missing-file behavior.
fn require_regular_file(path: &Path) -> Result<bool, DistributionError> {
  match fs::symlink_metadata(path) {
    Ok(metadata) if metadata.file_type().is_symlink() => {
      Err(DistributionError::PolicyDenied(format!(
        "{} is a symbolic link; package files must be regular files",
        path.display()
      )))
    }
    Ok(metadata) if !metadata.file_type().is_file() => Err(DistributionError::PolicyDenied(
      format!("{} is not a regular file", path.display()),
    )),
    Ok(_) => Ok(true),
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
    Err(error) => Err(DistributionError::Io(format!(
      "{}: {error}",
      path.display()
    ))),
  }
}

/// A local package directory that has been parsed but not installed.
#[derive(Clone, Debug)]
pub struct LocalPackage {
  /// Package directory.
  pub directory: PathBuf,
  /// Raw manifest bytes.
  pub manifest_bytes: Vec<u8>,
  /// Parsed manifest.
  pub manifest: Manifest,
  /// Optional raw signature bytes.
  pub signature_bytes: Option<Vec<u8>>,
}

/// Read a local package directory. No native code is loaded.
///
/// The manifest and signature must be regular files; symlinked or non-file
/// package files are rejected with [`DistributionError::PolicyDenied`].
pub fn read_local_package(directory: &Path) -> Result<LocalPackage, DistributionError> {
  let manifest_path = directory.join(MANIFEST_FILE);
  require_regular_file(&manifest_path)?;
  let manifest_bytes = fs::read(&manifest_path)
    .map_err(|error| DistributionError::Io(format!("{}: {error}", manifest_path.display())))?;
  let manifest = parse_manifest(&manifest_bytes)?;
  let signature_path = directory.join(SIGNATURE_FILE);
  let signature_bytes = if require_regular_file(&signature_path)? {
    Some(
      fs::read(&signature_path)
        .map_err(|error| DistributionError::Io(format!("{}: {error}", signature_path.display())))?,
    )
  } else {
    None
  };
  Ok(LocalPackage {
    directory: directory.to_path_buf(),
    manifest_bytes,
    manifest,
    signature_bytes,
  })
}

/// Verify a local package against a trust policy.
///
/// The payload must be a regular file inside the package directory; symlinked
/// payloads, payload directories, and unsafe payload path components are
/// rejected with [`DistributionError::PolicyDenied`].
pub fn verify_local_package(
  package: &LocalPackage,
  policy: &TrustPolicy,
) -> Result<VerificationReport, DistributionError> {
  let manifest = &package.manifest;
  let mut reasons = Vec::new();

  let mut signature_status = SignatureStatus::Unsigned;
  let mut signer = None;
  let mut key_id_value = None;
  if let Some(signature_bytes) = &package.signature_bytes {
    match serde_json::from_slice::<SignatureFile>(signature_bytes) {
      Ok(file) => {
        key_id_value = Some(file.key_id.clone());
        if file.algorithm != "ed25519" {
          signature_status = SignatureStatus::Invalid;
          reasons.push(format!(
            "unsupported signature algorithm `{}`",
            file.algorithm
          ));
        } else {
          match verify_signature_bytes(&file, &package.manifest_bytes, policy) {
            Ok(Some(label)) => {
              signature_status = SignatureStatus::Trusted;
              signer = Some(label);
            }
            Ok(None) => {
              signature_status = SignatureStatus::Untrusted;
              reasons.push("signature is valid but the key is not trusted".into());
            }
            Err(message) => {
              signature_status = SignatureStatus::Invalid;
              reasons.push(message);
            }
          }
        }
      }
      Err(error) => {
        signature_status = SignatureStatus::Invalid;
        reasons.push(format!("signature file is malformed: {error}"));
      }
    }
  } else if !policy.allow_unsigned {
    reasons.push("package is unsigned and the policy requires a signature".into());
  }

  if !is_safe_component(&manifest.payload.file) {
    return Err(DistributionError::PolicyDenied(format!(
      "payload file `{}` is not a single safe path component",
      manifest.payload.file
    )));
  }
  let payload_path = package.directory.join(&manifest.payload.file);
  require_regular_file(&payload_path)?;
  let payload = fs::read(&payload_path)
    .map_err(|error| DistributionError::Io(format!("{}: {error}", payload_path.display())))?;
  let payload_digest = digest_bytes(&payload);
  let digest_ok = payload_digest == manifest.payload.digest;
  let size_ok = payload.len() as u64 == manifest.payload.size;
  if !digest_ok {
    reasons.push("payload digest does not match the manifest".into());
  }
  if !size_ok {
    reasons.push("payload size does not match the manifest".into());
  }
  let abi_ok = manifest.abi.validate().is_ok();
  if !abi_ok {
    reasons.push("package ABI does not match this host".into());
  }

  let signature_ok = match signature_status {
    SignatureStatus::Trusted => true,
    SignatureStatus::Unsigned => policy.allow_unsigned,
    SignatureStatus::Untrusted | SignatureStatus::Invalid => false,
  };
  let policy_decision = if signature_ok && digest_ok && size_ok && abi_ok && reasons.is_empty() {
    PolicyDecision::Allowed
  } else {
    PolicyDecision::Denied
  };

  Ok(VerificationReport {
    signature: signature_status,
    signer,
    key_id: key_id_value,
    manifest_digest: digest_bytes(&package.manifest_bytes),
    payload_digest,
    digest_ok,
    size_ok,
    abi_ok,
    policy: policy_decision,
    reasons,
  })
}

fn verify_signature_bytes(
  file: &SignatureFile,
  manifest_bytes: &[u8],
  policy: &TrustPolicy,
) -> Result<Option<String>, String> {
  let public_key = BASE64
    .decode(&file.public_key)
    .map_err(|error| format!("public key is not base64: {error}"))?;
  let signature = BASE64
    .decode(&file.signature)
    .map_err(|error| format!("signature is not base64: {error}"))?;
  let computed_key_id = key_id(&public_key);
  if computed_key_id != file.key_id {
    return Err("signature key ID does not match the public key".into());
  }
  let verifier = signature::UnparsedPublicKey::new(&signature::ED25519, &public_key);
  verifier
    .verify(manifest_bytes, &signature)
    .map_err(|_| "signature does not verify over the manifest bytes".to_owned())?;
  for key in &policy.trusted_keys {
    let trusted = BASE64
      .decode(&key.public_key)
      .map_err(|error| format!("trusted key is not base64: {error}"))?;
    if trusted == public_key {
      return Ok(Some(
        key.label.clone().unwrap_or_else(|| computed_key_id.clone()),
      ));
    }
  }
  Ok(None)
}

/// Generate a fresh Ed25519 key pair as PKCS#8 bytes for tests and tooling.
pub fn generate_signing_key() -> Result<Vec<u8>, DistributionError> {
  let rng = ring::rand::SystemRandom::new();
  let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
    .map_err(|_| DistributionError::Signature("failed to generate signing key".into()))?;
  Ok(pkcs8.as_ref().to_vec())
}

/// Sign exact manifest bytes and return the signature file bytes.
pub fn sign_manifest(manifest_bytes: &[u8], pkcs8: &[u8]) -> Result<Vec<u8>, DistributionError> {
  let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8)
    .map_err(|error| DistributionError::Signature(format!("invalid signing key: {error}")))?;
  let public_key = key_pair.public_key().as_ref().to_vec();
  let signature = key_pair.sign(manifest_bytes);
  let file = SignatureFile {
    algorithm: "ed25519".into(),
    public_key: BASE64.encode(&public_key),
    key_id: key_id(&public_key),
    signature: BASE64.encode(signature.as_ref()),
  };
  serde_json::to_vec_pretty(&file).map_err(|error| DistributionError::Signature(error.to_string()))
}

/// Trusted key derived from a PKCS#8 signing key.
pub fn trusted_key_from_pkcs8(
  pkcs8: &[u8],
  label: Option<String>,
) -> Result<TrustedKey, DistributionError> {
  let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8)
    .map_err(|error| DistributionError::Signature(format!("invalid signing key: {error}")))?;
  Ok(TrustedKey {
    public_key: BASE64.encode(key_pair.public_key().as_ref()),
    label,
  })
}

/// The manager-facing record of one immutable installed package.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledPackage {
  /// Parsed manifest.
  pub manifest: Manifest,
  /// Verification report captured at install time.
  pub report: VerificationReportRecord,
  /// Source used at install time.
  pub source: PackageSource,
  /// Installed payload path relative to the store root.
  pub payload_path: String,
  /// Manifest blake3 digest.
  pub manifest_digest: String,
}

/// Serializable verification record.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationReportRecord {
  /// Signature status.
  pub signature: String,
  /// Signer label.
  pub signer: Option<String>,
  /// Key ID.
  pub key_id: Option<String>,
  /// Manifest digest.
  pub manifest_digest: String,
  /// Payload digest.
  pub payload_digest: String,
  /// Whether the signature/policy allowed the package.
  pub allowed: bool,
  /// Denial reasons.
  pub reasons: Vec<String>,
}

impl From<&VerificationReport> for VerificationReportRecord {
  fn from(report: &VerificationReport) -> Self {
    Self {
      signature: match report.signature {
        SignatureStatus::Trusted => "trusted",
        SignatureStatus::Untrusted => "untrusted",
        SignatureStatus::Unsigned => "unsigned",
        SignatureStatus::Invalid => "invalid",
      }
      .into(),
      signer: report.signer.clone(),
      key_id: report.key_id.clone(),
      manifest_digest: report.manifest_digest.clone(),
      payload_digest: report.payload_digest.clone(),
      allowed: report.allowed(),
      reasons: report.reasons.clone(),
    }
  }
}

/// The immutable installed-package store. It owns installed files and
/// verification records, not activation state or runtime handles.
#[derive(Debug)]
pub struct PackageStore {
  root: PathBuf,
}

impl PackageStore {
  /// Open or create a store at a root directory.
  pub fn open(root: impl Into<PathBuf>) -> Result<Self, DistributionError> {
    let root = root.into();
    fs::create_dir_all(root.join("packages")).map_err(io_error)?;
    fs::create_dir_all(root.join("tmp")).map_err(io_error)?;
    let store = Self { root };
    // Recovery removes staging directories, so it must not run while another
    // store operation holds the lock: an in-flight install would lose its
    // staging directory. If the store is busy, skip recovery and let the
    // caller retry later.
    match StoreLock::acquire(&store.root) {
      Ok(_lock) => store.recover_staging()?,
      Err(DistributionError::Busy) => {}
      Err(error) => return Err(error),
    }
    Ok(store)
  }

  /// Store root.
  pub fn root(&self) -> &Path {
    &self.root
  }

  /// Path of an installed package's payload.
  pub fn payload_path(&self, id: &ArtifactId, version: &Version) -> PathBuf {
    self
      .root
      .join("packages")
      .join(id.as_str())
      .join(version.to_string())
      .join("payload")
  }

  /// Read the verification record for an installed package.
  pub fn record(
    &self,
    id: &ArtifactId,
    version: &Version,
  ) -> Result<Option<InstalledPackage>, DistributionError> {
    let path = self
      .root
      .join("packages")
      .join(id.as_str())
      .join(version.to_string())
      .join("record.json");
    match fs::read(&path) {
      Ok(bytes) => serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|error| DistributionError::CorruptState(format!("{}: {error}", path.display()))),
      Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
      Err(error) => Err(DistributionError::Io(error.to_string())),
    }
  }

  /// All installed packages, ordered by artifact ID and version.
  pub fn installed(&self) -> Result<Vec<InstalledPackage>, DistributionError> {
    let mut packages = Vec::new();
    let packages_root = self.root.join("packages");
    let ids = read_dir(&packages_root)?;
    for id_dir in ids {
      if !id_dir.is_dir() {
        continue;
      }
      for version_dir in read_dir(&id_dir)? {
        if !version_dir.is_dir() {
          continue;
        }
        let record_path = version_dir.join("record.json");
        let bytes = match fs::read(&record_path) {
          Ok(bytes) => bytes,
          Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
          Err(error) => return Err(DistributionError::Io(error.to_string())),
        };
        let record: InstalledPackage = serde_json::from_slice(&bytes).map_err(|error| {
          DistributionError::CorruptState(format!("{}: {error}", record_path.display()))
        })?;
        packages.push(record);
      }
    }
    packages.sort_by(|left, right| {
      left
        .manifest
        .id
        .cmp(&right.manifest.id)
        .then_with(|| left.manifest.version.cmp(&right.manifest.version))
    });
    Ok(packages)
  }

  /// Install a verified local package. Verification happens before any write;
  /// the package becomes visible atomically and an identical reinstall is
  /// idempotent.
  pub fn install(
    &self,
    package: &LocalPackage,
    report: &VerificationReport,
    source: PackageSource,
  ) -> Result<InstalledPackage, DistributionError> {
    if !report.allowed() {
      return Err(DistributionError::PolicyDenied(report.reasons.join("; ")));
    }
    let id = ArtifactId::new(package.manifest.id.clone())
      .map_err(|error| DistributionError::InvalidManifest(error.to_string()))?;
    if !is_safe_component(&package.manifest.payload.file) {
      return Err(DistributionError::PolicyDenied(format!(
        "payload file `{}` is not a single safe path component",
        package.manifest.payload.file
      )));
    }
    let _lock = StoreLock::acquire(&self.root)?;
    let final_dir = self
      .root
      .join("packages")
      .join(id.as_str())
      .join(package.manifest.version.to_string());
    if final_dir.exists() {
      let existing: InstalledPackage =
        serde_json::from_slice(&fs::read(final_dir.join("record.json")).map_err(io_error)?)
          .map_err(|error| DistributionError::CorruptState(error.to_string()))?;
      if existing.manifest_digest == report.manifest_digest {
        return Ok(existing);
      }
      return Err(DistributionError::AlreadyInstalled(format!(
        "{} {} is already installed with different content",
        id, package.manifest.version
      )));
    }
    // Re-check file kinds before writing: a caller can pass a package whose
    // files changed after verification, and symlinks must never be copied into
    // the store.
    let payload_source = package.directory.join(&package.manifest.payload.file);
    require_regular_file(&payload_source)?;
    let manifest_source = package.directory.join(MANIFEST_FILE);
    if !require_regular_file(&manifest_source)? {
      return Err(DistributionError::Io(format!(
        "{}: file not found",
        manifest_source.display()
      )));
    }
    let signature_source = package.directory.join(SIGNATURE_FILE);
    let has_signature = require_regular_file(&signature_source)?;
    let staging = self.root.join("tmp").join(format!(
      "{}-{}-{}",
      id,
      package.manifest.version,
      std::process::id()
    ));
    if staging.exists() {
      fs::remove_dir_all(&staging).map_err(io_error)?;
    }
    fs::create_dir_all(&staging).map_err(io_error)?;
    let payload_target = staging.join("payload");
    fs::copy(&payload_source, &payload_target).map_err(io_error)?;
    let digest = digest_bytes(&fs::read(&payload_target).map_err(io_error)?);
    if digest != package.manifest.payload.digest {
      let _ = fs::remove_dir_all(&staging);
      return Err(DistributionError::Payload(
        "payload changed between verification and installation".into(),
      ));
    }
    fs::copy(&manifest_source, staging.join(MANIFEST_FILE)).map_err(io_error)?;
    if has_signature {
      fs::copy(&signature_source, staging.join(SIGNATURE_FILE)).map_err(io_error)?;
    }
    let record = InstalledPackage {
      manifest: package.manifest.clone(),
      report: VerificationReportRecord::from(report),
      source,
      payload_path: "payload".into(),
      manifest_digest: report.manifest_digest.clone(),
    };
    fs::write(
      staging.join("record.json"),
      serde_json::to_vec_pretty(&record)
        .map_err(|error| DistributionError::Io(error.to_string()))?,
    )
    .map_err(io_error)?;
    File::open(&staging)
      .and_then(|file| file.sync_all())
      .map_err(io_error)?;
    if let Some(parent) = final_dir.parent() {
      fs::create_dir_all(parent).map_err(io_error)?;
    }
    fs::rename(&staging, &final_dir).map_err(io_error)?;
    Ok(record)
  }

  /// Remove an installed package. The caller must ensure it is not current or
  /// in use; the store itself tracks no activation.
  pub fn remove(&self, id: &ArtifactId, version: &Version) -> Result<(), DistributionError> {
    let _lock = StoreLock::acquire(&self.root)?;
    let dir = self
      .root
      .join("packages")
      .join(id.as_str())
      .join(version.to_string());
    if !dir.exists() {
      return Err(DistributionError::NotInstalled(format!("{id} {version}")));
    }
    let temporary =
      self
        .root
        .join("tmp")
        .join(format!("remove-{}-{}-{}", id, version, std::process::id()));
    fs::rename(&dir, &temporary).map_err(io_error)?;
    fs::remove_dir_all(&temporary).map_err(io_error)?;
    if let Some(id_dir) = dir.parent()
      && read_dir(id_dir)
        .map(|entries| entries.is_empty())
        .unwrap_or(false)
    {
      let _ = fs::remove_dir(id_dir);
    }
    Ok(())
  }

  fn recover_staging(&self) -> Result<(), DistributionError> {
    let tmp = self.root.join("tmp");
    for entry in read_dir(&tmp)? {
      let name = entry
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
      if name.starts_with("remove-") {
        let _ = fs::remove_dir_all(&entry);
      } else {
        // A staging directory left by an interrupted install was never
        // published; removing it keeps the store clean.
        let _ = fs::remove_dir_all(&entry);
      }
    }
    Ok(())
  }
}

fn read_dir(path: &Path) -> Result<Vec<PathBuf>, DistributionError> {
  match fs::read_dir(path) {
    Ok(entries) => entries
      .map(|entry| entry.map(|entry| entry.path()).map_err(io_error))
      .collect(),
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
    Err(error) => Err(io_error(error)),
  }
}

fn io_error(error: std::io::Error) -> DistributionError {
  DistributionError::Io(error.to_string())
}

struct StoreLock {
  file: File,
}

impl StoreLock {
  fn acquire(root: &Path) -> Result<Self, DistributionError> {
    let path = root.join("store.lock");
    let file = OpenOptions::new()
      .create(true)
      .truncate(false)
      .write(true)
      .open(&path)
      .map_err(io_error)?;
    match file.try_lock() {
      Ok(()) => Ok(Self { file }),
      Err(std::fs::TryLockError::WouldBlock) => Err(DistributionError::Busy),
      Err(std::fs::TryLockError::Error(error)) => Err(io_error(error)),
    }
  }
}

impl Drop for StoreLock {
  fn drop(&mut self) {
    let _ = self.file.unlock();
  }
}

/// A configured set of local sources plus an optional injected fetcher.
pub struct Sources {
  /// Local directories that each contain one package.
  pub directories: Vec<PathBuf>,
  /// Local registry roots.
  pub registries: Vec<PathBuf>,
  /// Optional fetcher for remote locators.
  pub fetcher: Option<Box<dyn SourceFetcher>>,
}

impl std::fmt::Debug for Sources {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Sources")
      .field("directories", &self.directories)
      .field("registries", &self.registries)
      .field("has_fetcher", &self.fetcher.is_some())
      .finish()
  }
}

impl Sources {
  /// An empty source set.
  pub fn new() -> Self {
    Self {
      directories: Vec::new(),
      registries: Vec::new(),
      fetcher: None,
    }
  }

  /// Discover local candidates without verifying or loading anything.
  pub fn scan(&self) -> Result<Vec<Candidate>, DistributionError> {
    let mut candidates = Vec::new();
    for directory in &self.directories {
      if directory.join(MANIFEST_FILE).exists() {
        let package = read_local_package(directory)?;
        candidates.push(Candidate {
          source: PackageSource::Directory {
            path: directory.clone(),
          },
          manifest: package.manifest,
          directory: Some(directory.clone()),
          report: None,
        });
      }
    }
    for registry in &self.registries {
      for entry in read_dir(registry)? {
        if entry.join(MANIFEST_FILE).exists() {
          let package = read_local_package(&entry)?;
          candidates.push(Candidate {
            source: PackageSource::LocalRegistry {
              root: registry.clone(),
            },
            manifest: package.manifest,
            directory: Some(entry),
            report: None,
          });
        }
      }
    }
    candidates.sort_by(|left, right| {
      left
        .manifest
        .id
        .cmp(&right.manifest.id)
        .then_with(|| left.manifest.version.cmp(&right.manifest.version))
        .then_with(|| format!("{:?}", left.source).cmp(&format!("{:?}", right.source)))
    });
    Ok(candidates)
  }

  /// Fetch one remote package through the configured [`SourceFetcher`].
  ///
  /// Returns [`DistributionError::UnsupportedSource`] when no fetcher is
  /// configured. A fresh temporary directory is created for the fetch; the
  /// fetcher writes the package files into it and returns that same directory.
  /// The returned candidate carries `directory: Some(...)` and `report: None`;
  /// the caller owns the directory and should remove it when done (for example
  /// after [`PackageStore::install`] has copied the package files). On any
  /// error the temporary directory is removed.
  ///
  /// This crate performs no network I/O; the injected fetcher is entirely
  /// responsible for retrieving the package. Use [`Sources::fetch_verified`]
  /// when a verification report is wanted immediately.
  pub fn fetch(&self, locator: &str) -> Result<Candidate, DistributionError> {
    let Some(fetcher) = &self.fetcher else {
      return Err(DistributionError::UnsupportedSource(format!(
        "no source fetcher is configured for remote locator `{locator}`"
      )));
    };
    let destination = fresh_fetch_directory()?;
    let fetched = match fetcher.fetch(locator, &destination) {
      Ok(path) => path,
      Err(error) => {
        let _ = fs::remove_dir_all(&destination);
        return Err(error);
      }
    };
    if fetched != destination {
      let _ = fs::remove_dir_all(&destination);
      return Err(DistributionError::UnsupportedSource(format!(
        "source fetcher returned `{}` instead of the supplied destination `{}`",
        fetched.display(),
        destination.display()
      )));
    }
    match read_local_package(&destination) {
      Ok(package) => Ok(Candidate {
        source: PackageSource::Remote {
          locator: locator.to_owned(),
        },
        manifest: package.manifest,
        directory: Some(destination),
        report: None,
      }),
      Err(error) => {
        let _ = fs::remove_dir_all(&destination);
        Err(error)
      }
    }
  }

  /// Fetch several remote locators and return unverified candidates.
  ///
  /// Each candidate owns a fresh directory exactly like [`Sources::fetch`].
  /// If any fetch fails, directories fetched earlier in this call are removed.
  pub fn scan_remote(&self, locators: &[String]) -> Result<Vec<Candidate>, DistributionError> {
    let mut candidates = Vec::with_capacity(locators.len());
    for locator in locators {
      match self.fetch(locator) {
        Ok(candidate) => candidates.push(candidate),
        Err(error) => {
          remove_candidate_directories(&candidates);
          return Err(error);
        }
      }
    }
    candidates.sort_by(|left, right| {
      left
        .manifest
        .id
        .cmp(&right.manifest.id)
        .then_with(|| left.manifest.version.cmp(&right.manifest.version))
        .then_with(|| format!("{:?}", left.source).cmp(&format!("{:?}", right.source)))
    });
    Ok(candidates)
  }

  /// Fetch and verify one remote package through the configured fetcher.
  ///
  /// The returned candidate carries the verification report. A report with a
  /// denied policy is returned as data (not an error) and the fetched directory
  /// is retained for the caller to inspect or remove. Errors from the fetcher,
  /// reading, or verification remove the fetched directory.
  pub fn fetch_verified(
    &self,
    locator: &str,
    policy: &TrustPolicy,
  ) -> Result<Candidate, DistributionError> {
    let mut candidate = self.fetch(locator)?;
    let Some(directory) = candidate.directory.clone() else {
      return Err(DistributionError::Io(
        "fetched candidate has no package directory".into(),
      ));
    };
    match read_local_package(&directory).and_then(|package| verify_local_package(&package, policy))
    {
      Ok(report) => {
        candidate.report = Some(report);
        Ok(candidate)
      }
      Err(error) => {
        let _ = fs::remove_dir_all(&directory);
        Err(error)
      }
    }
  }
}

impl Default for Sources {
  fn default() -> Self {
    Self::new()
  }
}

static FETCH_DIRECTORY_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn fresh_fetch_directory() -> Result<PathBuf, DistributionError> {
  let base = std::env::temp_dir();
  for _ in 0..64 {
    let sequence = FETCH_DIRECTORY_COUNTER.fetch_add(1, Ordering::Relaxed);
    let directory = base.join(format!("fibrae-fetch-{}-{sequence}", std::process::id()));
    match fs::create_dir(&directory) {
      Ok(()) => return Ok(directory),
      Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
      Err(error) => return Err(io_error(error)),
    }
  }
  Err(DistributionError::Io(
    "could not allocate a temporary fetch directory".into(),
  ))
}

fn remove_candidate_directories(candidates: &[Candidate]) {
  for candidate in candidates {
    if let Some(directory) = &candidate.directory {
      let _ = fs::remove_dir_all(directory);
    }
  }
}

/// A dependency resolution problem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolutionError {
  /// No candidate satisfies a requirement.
  Missing {
    /// Required artifact ID.
    id: String,
    /// Requirement.
    requirement: String,
  },
  /// Two selected versions or constraints conflict.
  Conflict {
    /// First artifact ID.
    left: String,
    /// Second artifact ID.
    right: String,
  },
  /// A dependency cycle was found.
  Cycle {
    /// Cycle path.
    path: Vec<String>,
  },
  /// Multiple sources offer the same ID/version with different content.
  Ambiguous {
    /// Artifact ID.
    id: String,
    /// Version.
    version: Version,
  },
}

impl ResolutionError {
  /// Stable code.
  pub fn code(&self) -> &'static str {
    match self {
      Self::Missing { .. } => "dependency_missing",
      Self::Conflict { .. } => "dependency_conflict",
      Self::Cycle { .. } => "dependency_cycle",
      Self::Ambiguous { .. } => "ambiguous_candidate",
    }
  }
}

/// Resolve one selected version per artifact ID from manifests.
///
/// The highest satisfying version is chosen. Sources have no privilege. Use
/// [`resolve_preferring`] to keep an installed selection stable. The result is
/// topologically ordered with dependencies first.
pub fn resolve(
  roots: &[Dependency],
  candidates: &[Manifest],
) -> Result<Vec<Manifest>, ResolutionError> {
  resolve_preferring(roots, candidates, &[])
}

/// Resolve like [`resolve`], preferring a matching manifest from `preferred`
/// (normally the installed packages) when one satisfies a requirement.
///
/// Preferred order is significant: the first satisfying manifest wins, so
/// callers can pass the current selection before other installed versions.
/// Preferred manifests need not be repeated in `candidates`; identical
/// duplicates are collapsed, while differing manifests for the same ID and
/// version still report an ambiguity. This keeps installed selections stable
/// while still refusing to silently choose between two sources that disagree.
pub fn resolve_preferring(
  roots: &[Dependency],
  candidates: &[Manifest],
  preferred: &[Manifest],
) -> Result<Vec<Manifest>, ResolutionError> {
  let root_ids: BTreeSet<String> = roots.iter().map(|root| root.id.clone()).collect();
  let mut selected: BTreeMap<String, Manifest> = BTreeMap::new();
  let mut pending: Vec<Dependency> = roots.to_vec();
  while let Some(dependency) = pending.pop() {
    let requirement =
      VersionReq::parse(&dependency.requirement).map_err(|_| ResolutionError::Missing {
        id: dependency.id.clone(),
        requirement: dependency.requirement.clone(),
      })?;
    if let Some(current) = selected.get(&dependency.id) {
      if !requirement.matches(&current.version) {
        return Err(ResolutionError::Conflict {
          left: dependency.id.clone(),
          right: dependency.requirement.clone(),
        });
      }
      continue;
    }
    let mut matching: Vec<&Manifest> = candidates
      .iter()
      .filter(|manifest| manifest.id == dependency.id && requirement.matches(&manifest.version))
      .collect();
    for manifest in preferred {
      if manifest.id == dependency.id
        && requirement.matches(&manifest.version)
        && !matching.contains(&manifest)
      {
        matching.push(manifest);
      }
    }
    // Identical manifests from several sources describe the same content and
    // are not an ambiguity. Differing manifests for the same ID and version
    // remain distinct entries and are reported below.
    let mut unique: Vec<&Manifest> = Vec::with_capacity(matching.len());
    for manifest in matching {
      if !unique.contains(&manifest) {
        unique.push(manifest);
      }
    }
    let matching = unique;
    let chosen = preferred
      .iter()
      .find(|manifest| {
        manifest.id == dependency.id
          && requirement.matches(&manifest.version)
          && matching.contains(manifest)
      })
      .or_else(|| {
        matching
          .iter()
          .max_by(|left, right| left.version.cmp(&right.version))
          .copied()
      });
    let Some(chosen) = chosen else {
      return Err(ResolutionError::Missing {
        id: dependency.id.clone(),
        requirement: dependency.requirement.clone(),
      });
    };
    let duplicate: Vec<&&Manifest> = matching
      .iter()
      .filter(|manifest| manifest.version == chosen.version)
      .collect();
    if duplicate.len() > 1 {
      return Err(ResolutionError::Ambiguous {
        id: dependency.id.clone(),
        version: chosen.version.clone(),
      });
    }
    // A manifest must not conflict with itself, with a root artifact, with an
    // already selected artifact, or be named by an already selected manifest's
    // conflict list. Conflicts with artifacts that are not part of the
    // selection are allowed.
    if chosen.conflicts.contains(&chosen.id) {
      return Err(ResolutionError::Conflict {
        left: chosen.id.clone(),
        right: chosen.id.clone(),
      });
    }
    for conflict in &chosen.conflicts {
      if root_ids.contains(conflict) || selected.contains_key(conflict) {
        return Err(ResolutionError::Conflict {
          left: chosen.id.clone(),
          right: conflict.clone(),
        });
      }
    }
    for existing in selected.values() {
      if existing.conflicts.contains(&chosen.id) {
        return Err(ResolutionError::Conflict {
          left: existing.id.clone(),
          right: chosen.id.clone(),
        });
      }
    }
    for dependency in &chosen.dependencies {
      pending.push(dependency.clone());
    }
    selected.insert(dependency.id.clone(), (*chosen).clone());
  }
  // Topological order: dependencies first. Any cycle left after selection is
  // reported here.
  let mut ordered = Vec::new();
  let mut remaining: BTreeMap<String, Manifest> = selected;
  while !remaining.is_empty() {
    let next = remaining
      .iter()
      .find(|(_, manifest)| {
        manifest
          .dependencies
          .iter()
          .all(|dependency| !remaining.contains_key(&dependency.id))
      })
      .map(|(id, _)| id.clone());
    match next {
      Some(id) => {
        if let Some(manifest) = remaining.remove(&id) {
          ordered.push(manifest);
        }
      }
      None => {
        return Err(ResolutionError::Cycle {
          path: remaining.keys().cloned().collect(),
        });
      }
    }
  }
  Ok(ordered)
}

/// Whether a package is compatible with this host.
pub fn abi_compatible(manifest: &Manifest) -> bool {
  manifest.abi.validate().is_ok()
}
