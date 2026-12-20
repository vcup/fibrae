//! around-artifacts: generic native artifact host (ADR-0008).
//!
//! The host owns shared-library loading, ABI validation, generations, leases,
//! trust gating, and best-effort release. It has no domain vocabulary: a
//! codec, filter, source, or output bridge plugin translates artifact entries
//! into its own domain catalog.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use parking_lot::Mutex;

/// Stable artifact identity.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactId(String);

impl ArtifactId {
  /// Create an artifact identity from a non-empty stable ID.
  pub fn new(id: impl Into<String>) -> Result<Self, ArtifactError> {
    let id = id.into();
    if id.trim().is_empty() {
      return Err(ArtifactError::InvalidDescriptor(
        "artifact ID is empty".into(),
      ));
    }
    Ok(Self(id))
  }

  /// The stable ID string.
  pub fn as_str(&self) -> &str {
    &self.0
  }
}

/// Monotonic generation for one artifact identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactGeneration(u64);

impl ArtifactGeneration {
  /// The generation number.
  pub fn get(self) -> u64 {
    self.0
  }

  /// Construct a generation number for host bookkeeping and diagnostics.
  pub fn from_u64(generation: u64) -> Self {
    Self(generation)
  }
}

/// Explicit ABI identity verified before initialization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbiDescriptor {
  /// ABI version understood by the host.
  pub version: u32,
  /// SDK/trait layout identity for the artifact interface.
  pub interface: String,
  /// Target triple the artifact was built for.
  pub target: String,
  /// Pointer width in bits.
  pub pointer_width: u16,
}

impl AbiDescriptor {
  /// The ABI version supported by this host build.
  pub const CURRENT: u32 = 1;

  /// Validate core ABI compatibility (version, target, pointer width).
  pub fn validate(&self) -> Result<(), ArtifactError> {
    if self.version != Self::CURRENT {
      return Err(ArtifactError::AbiMismatch(format!(
        "artifact ABI version {} does not match host ABI version {}",
        self.version,
        Self::CURRENT
      )));
    }
    if self.target != std::env::consts::ARCH {
      return Err(ArtifactError::AbiMismatch(format!(
        "artifact target `{}` does not match host `{}`",
        self.target,
        std::env::consts::ARCH
      )));
    }
    let host_pointer_width = usize::BITS as u16;
    if self.pointer_width != host_pointer_width {
      return Err(ArtifactError::AbiMismatch(format!(
        "artifact pointer width {} does not match host {}",
        self.pointer_width, host_pointer_width
      )));
    }
    Ok(())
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
  /// Capability labels or entry names exposed by the artifact.
  pub entries: Vec<String>,
  /// Provenance for trust checks.
  pub source: ArtifactSource,
}

/// Lifecycle state of one generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactState {
  /// Loaded and validated, not yet published.
  Prepared,
  /// Published and serving new acquisitions.
  Published,
  /// Stopped serving new acquisitions while leases drain.
  Retiring,
  /// Fully retired and released.
  Retired,
  /// Failed during prepare, publish, or retire.
  Failed,
}

/// Release callback owned by the loaded artifact for plugin-allocated objects.
pub type ReleaseFn = unsafe extern "C" fn(ctx: *mut std::ffi::c_void);

/// An owned native library plus its validated descriptor.
pub struct LoadedArtifact {
  library: Arc<libloading::Library>,
  descriptor: ArtifactDescriptor,
  deinit: Option<unsafe extern "C" fn()>,
}

impl std::fmt::Debug for LoadedArtifact {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("LoadedArtifact")
      .field("descriptor", &self.descriptor)
      .finish_non_exhaustive()
  }
}

/// One immutable generation of an artifact.
pub struct ArtifactEntry {
  /// Generation number.
  pub generation: ArtifactGeneration,
  /// Descriptor from the artifact.
  pub descriptor: ArtifactDescriptor,
  /// Current state.
  pub state: ArtifactState,
  /// Live lease count.
  pub leases: usize,
  /// Resident artifact; taken and dropped at retirement.
  loaded: Option<LoadedArtifact>,
  /// Whether the library was released by retirement.
  unloaded: bool,
}

impl ArtifactEntry {
  /// Outstanding lease count.
  pub fn leases(&self) -> usize {
    self.leases
  }

  /// Whether the library was released.
  pub fn unloaded(&self) -> bool {
    self.unloaded
  }
}

/// An owned lease on a generation. Dropping it releases the lease and may
/// complete a pending retirement once the count reaches zero.
pub struct ArtifactLease {
  generation: ArtifactGeneration,
  entry: Arc<Mutex<ArtifactEntry>>,
  released: bool,
}

impl std::fmt::Debug for ArtifactLease {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("ArtifactLease")
      .field("generation", &self.generation)
      .field("released", &self.released)
      .finish()
  }
}

impl ArtifactLease {
  /// The generation this lease pins.
  pub fn generation(&self) -> ArtifactGeneration {
    self.generation
  }

  /// Run a provider callback with the generation library while the lease is
  /// held. The host lock is released before the callback runs.
  pub fn with_library<R>(
    &self,
    callback: impl FnOnce(&libloading::Library) -> R,
  ) -> Result<R, ArtifactError> {
    let library = {
      let entry = self.entry.lock();
      entry
        .loaded
        .as_ref()
        .map(|artifact| Arc::clone(&artifact.library))
    }
    .ok_or_else(|| ArtifactError::LoadFailed("artifact library is no longer resident".into()))?;
    Ok(callback(&library))
  }

  /// Explicitly release the lease; idempotent.
  pub fn release(mut self) {
    self.release_inner();
  }

  fn release_inner(&mut self) {
    if self.released {
      return;
    }
    self.released = true;
    let loaded = {
      let mut entry = self.entry.lock();
      entry.leases = entry.leases.saturating_sub(1);
      if entry.state == ArtifactState::Retiring && entry.leases == 0 {
        entry.state = ArtifactState::Retired;
        entry.unloaded = true;
        entry.loaded.take()
      } else {
        None
      }
    };
    if let Some(artifact) = loaded {
      release_loaded(artifact);
    }
  }
}

impl Drop for ArtifactLease {
  fn drop(&mut self) {
    self.release_inner();
  }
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
  /// No published generation exists.
  NoPublishedGeneration(String),
  /// A required symbol is missing.
  MissingSymbol(String),
  /// Initialization failed.
  InitFailed(String),
}

impl std::fmt::Display for ArtifactError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::InvalidDescriptor(message) => write!(f, "invalid artifact descriptor: {message}"),
      Self::AbiMismatch(message) => write!(f, "ABI mismatch: {message}"),
      Self::TrustDenied(message) => write!(f, "trust denied: {message}"),
      Self::LoadFailed(message) => write!(f, "failed to load artifact: {message}"),
      Self::UnknownArtifact(id) => write!(f, "unknown artifact `{id}`"),
      Self::NoPublishedGeneration(id) => write!(f, "no published generation for `{id}`"),
      Self::MissingSymbol(symbol) => write!(f, "missing artifact symbol `{symbol}`"),
      Self::InitFailed(message) => write!(f, "artifact initialization failed: {message}"),
    }
  }
}

impl std::error::Error for ArtifactError {}

/// Host bookkeeping for one artifact identity.
struct ArtifactRecord {
  generations: BTreeMap<ArtifactGeneration, Arc<Mutex<ArtifactEntry>>>,
  published: Option<ArtifactGeneration>,
  next_generation: u64,
}

/// The generic artifact host.
#[derive(Default)]
pub struct ArtifactHost {
  trust: TrustPolicy,
  artifacts: Mutex<BTreeMap<ArtifactId, ArtifactRecord>>,
}

impl std::fmt::Debug for ArtifactHost {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("ArtifactHost")
      .field("artifacts", &self.artifacts.lock().len())
      .finish()
  }
}

impl ArtifactHost {
  /// Create a host with the given trust policy.
  pub fn new(trust: TrustPolicy) -> Self {
    Self {
      trust,
      artifacts: Mutex::new(BTreeMap::new()),
    }
  }

  /// The host trust policy.
  pub fn trust_policy(&self) -> &TrustPolicy {
    &self.trust
  }

  /// Load and prepare a candidate generation without publishing it.
  ///
  /// Validation order: descriptor basics, trust policy, ABI identity,
  /// library load, optional init. A failure leaves the published generation
  /// untouched and releases the candidate.
  pub fn prepare(
    &self,
    descriptor: ArtifactDescriptor,
  ) -> Result<(ArtifactGeneration, ArtifactLease), ArtifactError> {
    if descriptor.entries.is_empty() {
      return Err(ArtifactError::InvalidDescriptor(
        "artifact declares no entries".into(),
      ));
    }
    self.trust.check(&descriptor.source)?;
    descriptor.abi.validate()?;
    let path =
      descriptor.source.path.clone().ok_or_else(|| {
        ArtifactError::LoadFailed("artifact source has no filesystem path".into())
      })?;
    let library = Arc::new(
      unsafe { libloading::Library::new(&path) }
        .map_err(|error| ArtifactError::LoadFailed(error.to_string()))?,
    );
    let init = resolve_optional_init(&library)?;
    let deinit = resolve_optional_deinit(&library)?;
    if let Some(init) = init {
      let status = unsafe { init() };
      if status != 0 {
        return Err(ArtifactError::InitFailed(format!(
          "artifact `{}` init returned {status}",
          descriptor.id.as_str()
        )));
      }
    }
    let artifact_id = descriptor.id.clone();
    let mut artifacts = self.artifacts.lock();
    let next = artifacts
      .get(&artifact_id)
      .map_or(1, |record| record.next_generation + 1);
    let generation = ArtifactGeneration(next);
    let entry = Arc::new(Mutex::new(ArtifactEntry {
      generation,
      descriptor: descriptor.clone(),
      state: ArtifactState::Prepared,
      leases: 1,
      loaded: Some(LoadedArtifact {
        library,
        descriptor: descriptor.clone(),
        deinit,
      }),
      unloaded: false,
    }));
    let record = artifacts
      .entry(artifact_id.clone())
      .or_insert_with(|| ArtifactRecord {
        generations: BTreeMap::new(),
        published: None,
        next_generation: 0,
      });
    record.next_generation = next;
    record.generations.insert(generation, Arc::clone(&entry));
    Ok((
      generation,
      ArtifactLease {
        generation,
        entry,
        released: false,
      },
    ))
  }

  /// Publish a prepared generation as current for its artifact.
  pub fn publish(
    &self,
    id: &ArtifactId,
    generation: ArtifactGeneration,
  ) -> Result<(), ArtifactError> {
    let mut artifacts = self.artifacts.lock();
    let record = artifacts
      .get_mut(id)
      .ok_or_else(|| ArtifactError::UnknownArtifact(id.as_str().to_owned()))?;
    let entry = record
      .generations
      .get(&generation)
      .ok_or_else(|| ArtifactError::NoPublishedGeneration(id.as_str().to_owned()))?;
    let mut entry = entry.lock();
    if !matches!(
      entry.state,
      ArtifactState::Prepared | ArtifactState::Published
    ) {
      return Err(ArtifactError::InvalidDescriptor(format!(
        "generation {} cannot be published (state {:?})",
        generation.get(),
        entry.state
      )));
    }
    entry.state = ArtifactState::Published;
    record.published = Some(generation);
    Ok(())
  }

  /// Acquire a lease on the currently published generation.
  pub fn acquire(&self, id: &ArtifactId) -> Result<ArtifactLease, ArtifactError> {
    let artifacts = self.artifacts.lock();
    let record = artifacts
      .get(id)
      .ok_or_else(|| ArtifactError::UnknownArtifact(id.as_str().to_owned()))?;
    let generation = record
      .published
      .ok_or_else(|| ArtifactError::NoPublishedGeneration(id.as_str().to_owned()))?;
    let entry_arc = record
      .generations
      .get(&generation)
      .ok_or_else(|| ArtifactError::NoPublishedGeneration(id.as_str().to_owned()))?;
    let mut entry = entry_arc.lock();
    if entry.state != ArtifactState::Published {
      return Err(ArtifactError::NoPublishedGeneration(id.as_str().to_owned()));
    }
    entry.leases += 1;
    drop(entry);
    Ok(ArtifactLease {
      generation,
      entry: Arc::clone(entry_arc),
      released: false,
    })
  }

  /// Acquire a lease on one specific generation, typically the generation a
  /// bridge provider was created from. Only a published generation serves new
  /// acquisitions; a retiring or retired generation rejects them.
  pub fn acquire_at(
    &self,
    id: &ArtifactId,
    generation: ArtifactGeneration,
  ) -> Result<ArtifactLease, ArtifactError> {
    let artifacts = self.artifacts.lock();
    let record = artifacts
      .get(id)
      .ok_or_else(|| ArtifactError::UnknownArtifact(id.as_str().to_owned()))?;
    let entry_arc = record
      .generations
      .get(&generation)
      .ok_or_else(|| ArtifactError::NoPublishedGeneration(id.as_str().to_owned()))?;
    let mut entry = entry_arc.lock();
    if entry.state != ArtifactState::Published {
      return Err(ArtifactError::NoPublishedGeneration(id.as_str().to_owned()));
    }
    entry.leases += 1;
    drop(entry);
    Ok(ArtifactLease {
      generation,
      entry: Arc::clone(entry_arc),
      released: false,
    })
  }

  /// Stop a generation from serving new acquisitions. If its leases are
  /// already drained, deinit and library release happen immediately;
  /// otherwise the final lease drop completes retirement exactly once.
  pub fn retire(
    &self,
    id: &ArtifactId,
    generation: ArtifactGeneration,
  ) -> Result<(), ArtifactError> {
    let artifacts = self.artifacts.lock();
    let record = artifacts
      .get(id)
      .ok_or_else(|| ArtifactError::UnknownArtifact(id.as_str().to_owned()))?;
    let entry_arc = record
      .generations
      .get(&generation)
      .ok_or_else(|| ArtifactError::NoPublishedGeneration(id.as_str().to_owned()))?;
    let loaded = {
      let mut entry = entry_arc.lock();
      if matches!(
        entry.state,
        ArtifactState::Retired | ArtifactState::Retiring
      ) {
        return Ok(());
      }
      entry.state = ArtifactState::Retiring;
      if entry.leases == 0 {
        entry.state = ArtifactState::Retired;
        entry.unloaded = true;
        entry.loaded.take()
      } else {
        None
      }
    };
    if let Some(artifact) = loaded {
      release_loaded(artifact);
    }
    drop(artifacts);
    let mut artifacts = self.artifacts.lock();
    if let Some(record) = artifacts.get_mut(id)
      && record.published == Some(generation)
    {
      record.published = None;
    }
    Ok(())
  }

  /// The published generation for an artifact, if any.
  pub fn published(&self, id: &ArtifactId) -> Option<ArtifactGeneration> {
    self
      .artifacts
      .lock()
      .get(id)
      .and_then(|record| record.published)
  }

  /// Current state of a generation.
  pub fn state(&self, id: &ArtifactId, generation: ArtifactGeneration) -> Option<ArtifactState> {
    let artifacts = self.artifacts.lock();
    let record = artifacts.get(id)?;
    let entry = record.generations.get(&generation)?.lock();
    Some(entry.state)
  }

  /// Lease count of a generation.
  pub fn leases(&self, id: &ArtifactId, generation: ArtifactGeneration) -> Option<usize> {
    let artifacts = self.artifacts.lock();
    let record = artifacts.get(id)?;
    let entry = record.generations.get(&generation)?.lock();
    Some(entry.leases)
  }

  /// Whether the generation library has been released (best effort).
  pub fn unloaded(&self, id: &ArtifactId, generation: ArtifactGeneration) -> Option<bool> {
    let artifacts = self.artifacts.lock();
    let record = artifacts.get(id)?;
    let entry = record.generations.get(&generation)?.lock();
    Some(entry.unloaded())
  }

  /// All known artifact IDs.
  pub fn artifact_ids(&self) -> Vec<ArtifactId> {
    self.artifacts.lock().keys().cloned().collect()
  }
}

fn release_loaded(artifact: LoadedArtifact) {
  if let Some(deinit) = artifact.deinit {
    unsafe { deinit() };
  }
  drop(artifact);
}
fn resolve_optional_init(
  library: &libloading::Library,
) -> Result<Option<unsafe extern "C" fn() -> i32>, ArtifactError> {
  let symbol = unsafe { library.get::<unsafe extern "C" fn() -> i32>(b"around_artifact_init\0") };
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
  let symbol = unsafe { library.get::<unsafe extern "C" fn()>(b"around_artifact_deinit\0") };
  match symbol {
    Ok(symbol) => {
      let function = *symbol;
      Ok(Some(function))
    }
    Err(_) => Ok(None),
  }
}
