//! Generic native artifact host.
//!
//! The host owns shared-library loading, ABI validation, trust gating, and
//! owned code handles. Code lifetime follows Rust ownership: a loaded artifact
//! stays mapped while any [`CodeHandle`] exists, and the last handle releases
//! the code. The host has no domain vocabulary.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use fibrae_abi::{AbiError, DEINIT_SYMBOL, INIT_SYMBOL};
use parking_lot::Mutex;

pub use fibrae_abi::{AbiDescriptor, ArtifactId};

impl From<AbiError> for ArtifactError {
  fn from(error: AbiError) -> Self {
    match error {
      AbiError::InvalidId(message) => Self::InvalidDescriptor(message),
      AbiError::AbiMismatch(message) => Self::AbiMismatch(message),
      AbiError::InvalidValue(message) => Self::InvalidDescriptor(message),
    }
  }
}

/// Provenance of one artifact.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactSource {
  /// Filesystem path, when discovered or installed by path.
  pub path: Option<PathBuf>,
  /// Digest of the artifact bytes, when known.
  pub digest: Option<String>,
  /// Whether the provenance was explicitly authorized by the user.
  pub user_authorized: bool,
}

/// Trust policy consulted before loading an artifact.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustPolicy {
  /// If set, only artifacts with one of these digests are allowed.
  pub allowed_digests: Vec<String>,
  /// Require an explicitly authorized provenance flag.
  pub require_user_authorization: bool,
}

impl TrustPolicy {
  /// Local same-user trust: artifacts in user-controlled locations are allowed.
  pub fn local_same_user() -> Self {
    Self::default()
  }

  /// Check a candidate source against the policy.
  pub fn check(&self, source: &ArtifactSource) -> Result<(), ArtifactError> {
    if self.require_user_authorization && !source.user_authorized {
      return Err(ArtifactError::TrustDenied(
        "artifact requires explicit user authorization".into(),
      ));
    }
    if !self.allowed_digests.is_empty() {
      let Some(digest) = &source.digest else {
        return Err(ArtifactError::TrustDenied(
          "artifact digest is unknown and an allowlist is configured".into(),
        ));
      };
      if !self.allowed_digests.contains(digest) {
        return Err(ArtifactError::TrustDenied(format!(
          "artifact digest `{digest}` is not allowed"
        )));
      }
    }
    Ok(())
  }
}

/// Descriptor supplied by a native artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactDescriptor {
  /// Stable artifact identity.
  pub id: ArtifactId,
  /// Artifact version string.
  pub version: String,
  /// ABI the artifact expects.
  pub abi: AbiDescriptor,
  /// Provenance for trust checks.
  pub source: ArtifactSource,
}

/// Status of one loaded artifact version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactStatus {
  /// Stable artifact identity.
  pub id: ArtifactId,
  /// Artifact version string.
  pub version: String,
  /// Live code handles across every loaded version of this artifact.
  pub handles: usize,
  /// Whether releasing the code failed and left it mapped.
  pub release_failed: bool,
}

/// Artifact host errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtifactError {
  /// Descriptor or argument was invalid.
  InvalidDescriptor(String),
  /// The artifact ABI does not match the host.
  AbiMismatch(String),
  /// The trust policy rejected the artifact.
  TrustDenied(String),
  /// Loading the library failed.
  LoadFailed(String),
  /// The artifact ID is unknown.
  UnknownArtifact(String),
  /// A required symbol is missing.
  MissingSymbol(String),
  /// Initialization failed.
  InitFailed(String),
  /// Releasing loaded code failed; the code remains mapped.
  ReleaseFailed(String),
}

impl std::fmt::Display for ArtifactError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::InvalidDescriptor(message) => write!(f, "invalid artifact descriptor: {message}"),
      Self::AbiMismatch(message) => write!(f, "ABI mismatch: {message}"),
      Self::TrustDenied(message) => write!(f, "trust denied: {message}"),
      Self::LoadFailed(message) => write!(f, "failed to load artifact: {message}"),
      Self::UnknownArtifact(id) => write!(f, "unknown artifact `{id}`"),
      Self::MissingSymbol(symbol) => write!(f, "missing artifact symbol `{symbol}`"),
      Self::InitFailed(message) => write!(f, "artifact initialization failed: {message}"),
      Self::ReleaseFailed(message) => write!(f, "artifact release failed: {message}"),
    }
  }
}

impl std::error::Error for ArtifactError {}

/// One loaded artifact version shared by every handle on it.
struct LoadedCode {
  descriptor: ArtifactDescriptor,
  library: Mutex<Option<Arc<libloading::Library>>>,
  deinit: Option<unsafe extern "C" fn()>,
  handles: AtomicUsize,
  release_failed: AtomicBool,
}

impl LoadedCode {
  fn handles(&self) -> usize {
    self.handles.load(Ordering::Acquire)
  }

  fn release_failed(&self) -> bool {
    self.release_failed.load(Ordering::Acquire)
  }

  fn library(&self) -> Option<Arc<libloading::Library>> {
    self.library.lock().as_ref().map(Arc::clone)
  }

  fn take_library(&self) -> Option<Arc<libloading::Library>> {
    self.library.lock().take()
  }

  fn restore_library(&self, library: Arc<libloading::Library>) {
    *self.library.lock() = Some(library);
  }
}

/// Shared host bookkeeping, cloned into every code handle.
#[derive(Default)]
struct HostState {
  artifacts: Mutex<BTreeMap<ArtifactId, Vec<Arc<LoadedCode>>>>,
}

impl HostState {
  fn remove(&self, code: &Arc<LoadedCode>) {
    let mut artifacts = self.artifacts.lock();
    let mut empty = false;
    if let Some(codes) = artifacts.get_mut(&code.descriptor.id) {
      codes.retain(|candidate| !Arc::ptr_eq(candidate, code));
      empty = codes.is_empty();
    }
    if empty {
      artifacts.remove(&code.descriptor.id);
    }
  }
}

/// An owned handle on loaded artifact code.
///
/// Cloning a handle keeps the code mapped; each clone is one handle in the
/// host's count. Releasing or dropping the last handle calls the artifact's
/// optional deinit hook and closes the library. Symbols resolve through the
/// handle without holding the host lock.
pub struct CodeHandle {
  code: Arc<LoadedCode>,
  host: Arc<HostState>,
  released: bool,
}

impl std::fmt::Debug for CodeHandle {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("CodeHandle")
      .field("id", &self.code.descriptor.id)
      .field("version", &self.code.descriptor.version)
      .field("released", &self.released)
      .finish_non_exhaustive()
  }
}

impl Clone for CodeHandle {
  fn clone(&self) -> Self {
    self.code.handles.fetch_add(1, Ordering::AcqRel);
    Self {
      code: Arc::clone(&self.code),
      host: Arc::clone(&self.host),
      released: false,
    }
  }
}

impl CodeHandle {
  /// The artifact identity this code belongs to.
  pub fn id(&self) -> &ArtifactId {
    &self.code.descriptor.id
  }

  /// The artifact version this code belongs to.
  pub fn version(&self) -> &str {
    &self.code.descriptor.version
  }

  /// The descriptor this code was loaded from.
  pub fn descriptor(&self) -> &ArtifactDescriptor {
    &self.code.descriptor
  }

  /// Resolve a symbol address through this handle without holding the host
  /// lock. The symbol name may be NUL-terminated.
  pub fn symbol_address(&self, name: &[u8]) -> Result<*const c_void, ArtifactError> {
    let library = self
      .code
      .library()
      .ok_or_else(|| ArtifactError::LoadFailed("artifact library is no longer resident".into()))?;
    // SAFETY: the caller only reads the returned address as the symbol it
    // names; the handle keeps the library mapped for the returned pointer's
    // intended use while any handle exists.
    let symbol = unsafe { library.get::<*const c_void>(name) };
    match symbol {
      Ok(symbol) => Ok(*symbol),
      Err(_) => Err(ArtifactError::MissingSymbol(display_symbol_name(name))),
    }
  }

  /// Release one handle. The last handle runs the optional deinit hook and
  /// closes the library; a close failure leaves the code mapped and returns
  /// [`ArtifactError::ReleaseFailed`].
  pub fn release(mut self) -> Result<(), ArtifactError> {
    self.released = true;
    self.release_inner()
  }

  fn release_inner(&self) -> Result<(), ArtifactError> {
    let previous = self.code.handles.fetch_sub(1, Ordering::AcqRel);
    if previous > 1 {
      return Ok(());
    }
    let library = self.code.take_library();
    let Some(library) = library else {
      // The library was already closed; only the bookkeeping remains.
      self.host.remove(&self.code);
      return Ok(());
    };
    // A symbol resolved through the handle can still hold an `Arc` to the
    // library. Do not run deinit until the library is uniquely owned, so a
    // failed release leaves the artifact initialized and mapped.
    let library = match Arc::try_unwrap(library) {
      Ok(library) => library,
      Err(library) => {
        self.code.restore_library(library);
        self.code.release_failed.store(true, Ordering::Release);
        return Err(ArtifactError::ReleaseFailed(
          "artifact library is still referenced".into(),
        ));
      }
    };
    if let Some(deinit) = self.code.deinit {
      // SAFETY: the artifact was initialized on load and its code is still
      // mapped while this last handle exists.
      unsafe { deinit() };
    }
    match library.close() {
      Ok(()) => {
        self.host.remove(&self.code);
        Ok(())
      }
      Err(error) => {
        // libloading forgets the handle on error: the code stays mapped and
        // the host reports a release failure until recovery.
        self.code.release_failed.store(true, Ordering::Release);
        Err(ArtifactError::ReleaseFailed(error.to_string()))
      }
    }
  }
}

impl Drop for CodeHandle {
  fn drop(&mut self) {
    if self.released {
      return;
    }
    // Best effort: a close failure is recorded on the host status.
    let _ = self.release_inner();
  }
}

/// The generic artifact host.
#[derive(Default)]
pub struct ArtifactHost {
  trust: TrustPolicy,
  state: Arc<HostState>,
}

impl std::fmt::Debug for ArtifactHost {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("ArtifactHost")
      .field("artifacts", &self.state.artifacts.lock().len())
      .finish_non_exhaustive()
  }
}

impl ArtifactHost {
  /// Create a host with the given trust policy.
  pub fn new(trust: TrustPolicy) -> Self {
    Self {
      trust,
      state: Arc::new(HostState::default()),
    }
  }

  /// The host trust policy.
  pub fn trust_policy(&self) -> &TrustPolicy {
    &self.trust
  }

  /// Load an artifact and return an owned code handle.
  ///
  /// Validation order: descriptor basics, trust policy, ABI identity, source
  /// path, library load, optional init hook. Trust and ABI failures never load
  /// the library or call init. Any failure leaves nothing loaded.
  pub fn load(&self, descriptor: ArtifactDescriptor) -> Result<CodeHandle, ArtifactError> {
    if descriptor.version.is_empty() {
      return Err(ArtifactError::InvalidDescriptor(
        "artifact version is empty".into(),
      ));
    }
    self.trust.check(&descriptor.source)?;
    descriptor.abi.validate()?;
    let path =
      descriptor.source.path.clone().ok_or_else(|| {
        ArtifactError::LoadFailed("artifact source has no filesystem path".into())
      })?;
    // SAFETY: the host trusts the artifact after the policy and ABI checks;
    // the library must expose the declared hooks.
    let library = Arc::new(
      unsafe { libloading::Library::new(&path) }
        .map_err(|error| ArtifactError::LoadFailed(error.to_string()))?,
    );
    let init = resolve_optional_init(&library)?;
    let deinit = resolve_optional_deinit(&library)?;
    if let Some(init) = init {
      // SAFETY: the symbol has the declared init hook signature.
      let status = unsafe { init() };
      if status != 0 {
        return Err(ArtifactError::InitFailed(format!(
          "artifact `{}` init returned {status}",
          descriptor.id.as_str()
        )));
      }
    }
    let id = descriptor.id.clone();
    let code = Arc::new(LoadedCode {
      descriptor,
      library: Mutex::new(Some(library)),
      deinit,
      handles: AtomicUsize::new(1),
      release_failed: AtomicBool::new(false),
    });
    self
      .state
      .artifacts
      .lock()
      .entry(id)
      .or_default()
      .push(Arc::clone(&code));
    Ok(CodeHandle {
      code,
      host: Arc::clone(&self.state),
      released: false,
    })
  }

  /// Live code handles for an artifact across its loaded versions.
  pub fn handles(&self, id: &ArtifactId) -> usize {
    let artifacts = self.state.artifacts.lock();
    artifacts
      .get(id)
      .map_or(0, |codes| codes.iter().map(|code| code.handles()).sum())
  }

  /// Loaded versions of an artifact with handle counts and release state.
  pub fn status(&self, id: &ArtifactId) -> Vec<ArtifactStatus> {
    let artifacts = self.state.artifacts.lock();
    artifacts.get(id).map_or_else(Vec::new, |codes| {
      codes
        .iter()
        .map(|code| ArtifactStatus {
          id: code.descriptor.id.clone(),
          version: code.descriptor.version.clone(),
          handles: code.handles(),
          release_failed: code.release_failed(),
        })
        .collect()
    })
  }

  /// Alias for [`ArtifactHost::status`].
  pub fn loaded(&self, id: &ArtifactId) -> Vec<ArtifactStatus> {
    self.status(id)
  }

  /// Whether releasing code for an artifact failed and left it mapped.
  pub fn release_failed(&self, id: &ArtifactId) -> bool {
    let artifacts = self.state.artifacts.lock();
    artifacts
      .get(id)
      .is_some_and(|codes| codes.iter().any(|code| code.release_failed()))
  }

  /// All artifact IDs with loaded or unreleased code.
  pub fn artifact_ids(&self) -> Vec<ArtifactId> {
    self.state.artifacts.lock().keys().cloned().collect()
  }
}

fn display_symbol_name(name: &[u8]) -> String {
  let name = name.strip_suffix(&[0]).unwrap_or(name);
  String::from_utf8_lossy(name).into_owned()
}

fn resolve_optional_init(
  library: &libloading::Library,
) -> Result<Option<unsafe extern "C" fn() -> i32>, ArtifactError> {
  // SAFETY: the init hook has the declared `extern "C" fn() -> i32` signature.
  let symbol = unsafe { library.get::<unsafe extern "C" fn() -> i32>(INIT_SYMBOL) };
  match symbol {
    Ok(symbol) => {
      let function = *symbol;
      Ok(Some(function))
    }
    Err(_) => Ok(None),
  }
}

fn resolve_optional_deinit(
  library: &libloading::Library,
) -> Result<Option<unsafe extern "C" fn()>, ArtifactError> {
  // SAFETY: the deinit hook has the declared `extern "C" fn()` signature.
  let symbol = unsafe { library.get::<unsafe extern "C" fn()>(DEINIT_SYMBOL) };
  match symbol {
    Ok(symbol) => {
      let function = *symbol;
      Ok(Some(function))
    }
    Err(_) => Ok(None),
  }
}
