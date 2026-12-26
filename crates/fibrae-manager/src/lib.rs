//! Headless plugin manager: planning, install, activation, rollback, configuration, and history.
//!
//! The manager owns selection (current and previous versions), operation
//! planning, approval gates, dependency resolution, durable state, and audit
//! history. The immutable package store owns installed files and verification
//! records; the artifact host owns loaded generations and leases. The host
//! application supplies a [`PluginLifecycle`] adapter for kernel binding.
//! No UI, CLI, format parser, network client, or Git client is part of this
//! crate's normal dependencies.

#![expect(
  clippy::expect_used,
  reason = "the manager's own locks are never held across callbacks; a poisoned lock is unrecoverable"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use fibrae_abi::{AbiDescriptor, ArtifactId};
use fibrae_artifacts::{ArtifactDescriptor, ArtifactGeneration, ArtifactHost, ArtifactSource};
use fibrae_config::{
  ConfigBinding, ConfigEdit, ConfigError, ConfigPath, ConfigStore, Schema, Value,
};
use fibrae_distribution::{
  Candidate, Dependency, DistributionError, InstalledPackage, LocalPackage, Manifest,
  PackageSource, PackageStore, PolicyDecision, ResolutionError, Sources,
  TrustPolicy as PackageTrustPolicy, VerificationReportRecord, abi_compatible, digest_bytes,
  read_local_package, resolve_preferring, verify_local_package,
};
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};

/// Stable machine-readable manager error codes.
pub mod codes {
  /// Another manager operation is in progress.
  pub const BUSY: &str = "busy";
  /// The plan was made against an older state revision.
  pub const STALE_PLAN: &str = "stale_plan";
  /// The plan requires a confirmation the caller did not grant.
  pub const CONFIRMATION_REQUIRED: &str = "confirmation_required";
  /// A package is not installed.
  pub const NOT_INSTALLED: &str = "not_installed";
  /// A package is already active at the requested version.
  pub const ALREADY_ACTIVE: &str = "already_active";
  /// A package is not active.
  pub const NOT_ACTIVE: &str = "not_active";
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
  /// The artifact host rejected the load or lifecycle transition.
  pub const ARTIFACT: &str = "artifact";
  /// The lifecycle adapter failed.
  pub const LIFECYCLE: &str = "lifecycle";
  /// A configuration operation failed.
  pub const CONFIG: &str = "config";
  /// The requested operation is invalid.
  pub const INVALID_REQUEST: &str = "invalid_request";
  /// Durable state is corrupt.
  pub const CORRUPT_STATE: &str = "corrupt_state";
  /// Durable state or a journal needs operator recovery before it can be used.
  pub const RECOVERY_REQUIRED: &str = "recovery_required";
  /// The package is currently active and cannot be removed.
  pub const CURRENT_PACKAGE: &str = "current_package";
  /// Filesystem or locking failed.
  pub const IO: &str = "io";
}

/// Manager errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManagerError {
  /// Another operation is in progress.
  Busy,
  /// The plan no longer matches state.
  StalePlan,
  /// A required confirmation was not granted.
  ConfirmationRequired(String),
  /// A package is not installed.
  NotInstalled(String),
  /// A package is already active.
  AlreadyActive(String),
  /// A package is not active.
  NotActive(String),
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
  /// The lifecycle adapter failed.
  Lifecycle(String),
  /// Configuration failed.
  Config(String),
  /// The request is invalid.
  InvalidRequest(String),
  /// Durable state is corrupt.
  CorruptState(String),
  /// Durable state or a journal needs operator recovery.
  RecoveryRequired(String),
  /// The package is currently active.
  CurrentPackage(String),
  /// Filesystem or locking failed.
  Io(String),
}

impl ManagerError {
  /// Stable error code.
  pub fn code(&self) -> &'static str {
    match self {
      Self::Busy => codes::BUSY,
      Self::StalePlan => codes::STALE_PLAN,
      Self::ConfirmationRequired(_) => codes::CONFIRMATION_REQUIRED,
      Self::NotInstalled(_) => codes::NOT_INSTALLED,
      Self::AlreadyActive(_) => codes::ALREADY_ACTIVE,
      Self::NotActive(_) => codes::NOT_ACTIVE,
      Self::ReverseDependency(_) => codes::REVERSE_DEPENDENCY,
      Self::Dependency(ResolutionError::Missing { .. }) => codes::DEPENDENCY_MISSING,
      Self::Dependency(ResolutionError::Conflict { .. }) => codes::DEPENDENCY_CONFLICT,
      Self::Dependency(ResolutionError::Cycle { .. }) => codes::DEPENDENCY_CYCLE,
      Self::Dependency(ResolutionError::Ambiguous { .. }) => codes::AMBIGUOUS_CANDIDATE,
      Self::PolicyDenied(_) => codes::POLICY_DENIED,
      Self::AbiMismatch(_) => codes::ABI_MISMATCH,
      Self::Artifact(_) => codes::ARTIFACT,
      Self::Lifecycle(_) => codes::LIFECYCLE,
      Self::Config(_) => codes::CONFIG,
      Self::InvalidRequest(_) => codes::INVALID_REQUEST,
      Self::CorruptState(_) => codes::CORRUPT_STATE,
      Self::RecoveryRequired(_) => codes::RECOVERY_REQUIRED,
      Self::CurrentPackage(_) => codes::CURRENT_PACKAGE,
      Self::Io(_) => codes::IO,
    }
  }
}

impl std::fmt::Display for ManagerError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Busy => f.write_str("another manager operation is in progress"),
      Self::StalePlan => f.write_str("the plan was made against an older state revision"),
      Self::ConfirmationRequired(reason) => write!(f, "confirmation required: {reason}"),
      Self::NotInstalled(id) => write!(f, "package `{id}` is not installed"),
      Self::AlreadyActive(id) => write!(f, "package `{id}` is already active"),
      Self::NotActive(id) => write!(f, "package `{id}` is not active"),
      Self::ReverseDependency(message) => write!(f, "reverse dependency blocks removal: {message}"),
      Self::Dependency(error) => write!(f, "dependency resolution failed: {error:?}"),
      Self::PolicyDenied(message) => write!(f, "package policy denied: {message}"),
      Self::AbiMismatch(message) => write!(f, "ABI mismatch: {message}"),
      Self::Artifact(message) => write!(f, "artifact host error: {message}"),
      Self::Lifecycle(message) => write!(f, "lifecycle error: {message}"),
      Self::Config(message) => write!(f, "configuration error: {message}"),
      Self::InvalidRequest(message) => write!(f, "invalid request: {message}"),
      Self::CorruptState(message) => write!(f, "corrupt manager state: {message}"),
      Self::RecoveryRequired(message) => write!(f, "manager recovery required: {message}"),
      Self::CurrentPackage(message) => write!(f, "package is active: {message}"),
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
      DistributionError::CurrentPackage(message) => Self::CurrentPackage(message),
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

/// A host request to the manager.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum Request {
  /// Install a package and its dependencies without activating it.
  Install {
    /// Artifact ID.
    id: String,
    /// Optional exact version.
    version: Option<String>,
  },
  /// Install and activate the highest available version newer than current.
  Update {
    /// Artifact ID.
    id: String,
  },
  /// Activate an installed package.
  Activate {
    /// Artifact ID.
    id: String,
    /// Optional exact version.
    version: Option<String>,
  },
  /// Deactivate an active package.
  Deactivate {
    /// Artifact ID.
    id: String,
  },
  /// Activate the previous version.
  Rollback {
    /// Artifact ID.
    id: String,
  },
  /// Deactivate and remove an installed package.
  Uninstall {
    /// Artifact ID.
    id: String,
    /// Also remove reverse dependents.
    cascade: bool,
  },
  /// Validate and apply configuration edits to the installed package.
  Configure {
    /// Artifact ID.
    id: String,
    /// Generic edits applied transactionally.
    edits: Vec<ConfigEdit>,
  },
}

/// One step in a plan.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum Step {
  /// Install an exact version.
  Install {
    /// Artifact ID.
    id: String,
    /// Version.
    version: String,
  },
  /// Activate an exact version.
  Activate {
    /// Artifact ID.
    id: String,
    /// Version.
    version: String,
  },
  /// Deactivate a package.
  Deactivate {
    /// Artifact ID.
    id: String,
  },
  /// Remove an installed version.
  Remove {
    /// Artifact ID.
    id: String,
    /// Version.
    version: String,
  },
  /// Apply configuration edits through the configured store.
  Configure {
    /// Artifact ID.
    id: String,
    /// Generic edits applied transactionally.
    edits: Vec<ConfigEdit>,
  },
}

/// A confirmation the host must grant before executing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confirmation {
  /// Native code will be loaded.
  NativeLoad,
  /// A package will be removed.
  RemovePackage,
}

/// A package included in a plan.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlannedPackage {
  /// Manifest.
  pub manifest: Manifest,
  /// Source.
  pub source: PackageSource,
  /// Local directory, for source verification at execution.
  #[serde(skip)]
  pub directory: Option<PathBuf>,
  /// Verification record.
  pub report: VerificationReportRecord,
  /// Whether verification and policy allowed it.
  pub allowed: bool,
}

/// A side-effect-free operation plan.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Plan {
  /// Plan identity.
  pub id: String,
  /// State revision the plan was made against.
  pub revision: u64,
  /// Requested operation.
  pub request: Request,
  /// Ordered steps.
  pub steps: Vec<Step>,
  /// Packages involved.
  pub packages: Vec<PlannedPackage>,
  /// Confirmations the host must grant.
  pub confirmations: Vec<Confirmation>,
  /// Non-fatal notes about the plan, such as a package that will be
  /// reinstalled because its installed copy differs from the source.
  #[serde(default)]
  pub warnings: Vec<String>,
}

/// Host approval for a plan. The manager cannot authenticate a human; the
/// embedding host constructs this only after obtaining consent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
  /// Plan identity.
  pub plan_id: String,
  /// State revision.
  pub revision: u64,
  /// Granted confirmations.
  pub confirmations: Vec<Confirmation>,
}

impl Approval {
  /// Grant all confirmations a plan requires.
  pub fn grant(plan: &Plan) -> Self {
    Self {
      plan_id: plan.id.clone(),
      revision: plan.revision,
      confirmations: plan.confirmations.clone(),
    }
  }
}

/// A change event for a display layer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
  /// Stable event code.
  pub code: String,
  /// Affected artifact ID.
  pub id: String,
  /// Affected version, when relevant.
  pub version: Option<String>,
  /// Human-readable detail.
  pub message: String,
}

/// A sink for change events emitted by executed plans.
pub trait EventSink: Send + Sync {
  /// Receive one event. A panicking sink is ignored and does not poison
  /// manager state.
  fn emit(&self, event: &Event);
}

/// One durable history entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
  /// Operation code.
  pub operation: String,
  /// Affected artifact ID.
  pub id: String,
  /// Affected version.
  pub version: Option<String>,
  /// Whether the operation succeeded.
  pub succeeded: bool,
  /// Stable error code on failure.
  pub error_code: Option<String>,
  /// Signer label captured from verification.
  pub signer: Option<String>,
  /// Payload digest captured from verification.
  pub payload_digest: Option<String>,
}

/// Maximum number of history entries retained in memory and on disk.
pub const HISTORY_LIMIT: usize = 1000;

/// The result of an executed plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationResult {
  /// New state revision.
  pub revision: u64,
  /// Events emitted in order.
  pub events: Vec<Event>,
  /// Audit entries appended.
  pub history: Vec<HistoryEntry>,
}

/// A read-only view of one plugin for a future UI.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PluginView {
  /// Artifact ID.
  pub id: String,
  /// Installed versions.
  pub installed: Vec<String>,
  /// Current selected version.
  pub current: Option<String>,
  /// Previous selected version.
  pub previous: Option<String>,
  /// Whether the current version is active.
  pub active: bool,
  /// Active generation, if any.
  pub generation: Option<u64>,
  /// Lease count for the active generation.
  pub leases: Option<usize>,
  /// Source recorded at install.
  pub source: Option<PackageSource>,
  /// Verification record.
  pub verification: Option<VerificationReportRecord>,
  /// Capabilities declared by the current manifest.
  pub capabilities: Vec<String>,
  /// Entries declared by the current manifest.
  pub entries: Vec<String>,
  /// Dependencies declared by the current manifest.
  pub dependencies: Vec<Dependency>,
  /// Configuration schema declared by the current manifest, when present.
  pub config_schema: Option<Schema>,
  /// Whether one or more retired generations still have outstanding
  /// artifact-host leases. Removal of such a generation waits for drain.
  pub pending_retirement: bool,
  /// Most recent durable history entry for this artifact, when any.
  pub last_operation: Option<HistoryEntry>,
}

/// A summary of the manifest fields relevant to source discovery.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ManifestSummary {
  /// Entry names exposed by the payload.
  pub entries: Vec<String>,
  /// Capability labels declared by the payload.
  pub capabilities: Vec<String>,
  /// Required dependencies.
  pub dependencies: Vec<Dependency>,
  /// Conflicting artifact IDs.
  pub conflicts: Vec<String>,
}

/// Dependency resolution state reported by a source scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DependencyStatus {
  /// Every dependency resolves and no declared conflict applies.
  Satisfied,
  /// A dependency has no satisfying candidate.
  Missing {
    /// Required artifact ID.
    id: String,
    /// Unsatisfied requirement.
    requirement: String,
  },
  /// Dependency constraints or declared conflicts cannot be satisfied.
  Conflict {
    /// First artifact ID.
    left: String,
    /// Conflicting artifact ID.
    right: String,
  },
  /// Dependencies form a cycle.
  Cycle {
    /// Cycle path.
    path: Vec<String>,
  },
  /// Multiple candidates provide a dependency version with different content.
  Ambiguous {
    /// Artifact ID.
    id: String,
    /// Conflicting version.
    version: String,
  },
}

impl DependencyStatus {
  /// Whether dependencies are satisfied.
  pub fn is_satisfied(&self) -> bool {
    matches!(self, Self::Satisfied)
  }

  /// Stable resolution error code, when not satisfied.
  pub fn code(&self) -> Option<&'static str> {
    match self {
      Self::Satisfied => None,
      Self::Missing { .. } => Some("dependency_missing"),
      Self::Conflict { .. } => Some("dependency_conflict"),
      Self::Cycle { .. } => Some("dependency_cycle"),
      Self::Ambiguous { .. } => Some("ambiguous_candidate"),
    }
  }
}

impl From<ResolutionError> for DependencyStatus {
  fn from(error: ResolutionError) -> Self {
    match error {
      ResolutionError::Missing { id, requirement } => Self::Missing { id, requirement },
      ResolutionError::Conflict { left, right } => Self::Conflict { left, right },
      ResolutionError::Cycle { path } => Self::Cycle { path },
      ResolutionError::Ambiguous { id, version } => Self::Ambiguous {
        id,
        version: version.to_string(),
      },
    }
  }
}

/// A package discovered from configured sources without loading native code.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScannedPackage {
  /// Artifact ID.
  pub id: String,
  /// Artifact version.
  pub version: String,
  /// Source the candidate came from.
  pub source: PackageSource,
  /// Summary of the manifest.
  pub manifest: ManifestSummary,
  /// Whether the declared ABI matches this host.
  pub abi_ok: bool,
  /// Whether verification and policy allowed the package.
  pub allowed: bool,
  /// Verification report captured without loading native code.
  pub report: VerificationReportRecord,
  /// Dependency resolution status.
  pub dependency_status: DependencyStatus,
}

/// Kernel-side activation request.
pub struct ActivationRequest {
  /// Artifact identity.
  pub id: ArtifactId,
  /// Version.
  pub version: Version,
  /// Manifest.
  pub manifest: Manifest,
  /// Installed payload path.
  pub payload_path: PathBuf,
  /// Artifact host used to acquire the lifecycle lease.
  pub host: Arc<ArtifactHost>,
  /// Published generation.
  pub generation: ArtifactGeneration,
}

/// A host-owned activated plugin.
pub trait ActivePlugin: Send {
  /// Unmount and release the lifecycle lease.
  fn deactivate(self: Box<Self>) -> Result<(), ManagerError>;
}

/// Host adapter that binds a published artifact generation to the kernel.
pub trait PluginLifecycle: Send + Sync {
  /// Activate a generation. The returned handle must hold an artifact lease
  /// on the generation; the manager verifies the lease count and refuses to
  /// report the plugin active otherwise.
  fn activate(&self, request: ActivationRequest) -> Result<Box<dyn ActivePlugin>, ManagerError>;
}

/// Manager configuration.
pub struct ManagerConfig {
  /// Manager state directory.
  pub root: PathBuf,
  /// Artifact host.
  pub host: Arc<ArtifactHost>,
  /// Trust policy for package verification.
  pub trust: PackageTrustPolicy,
  /// Local package sources.
  pub sources: Sources,
  /// Host lifecycle adapter.
  pub lifecycle: Arc<dyn PluginLifecycle>,
  /// Optional format-neutral configuration store.
  pub config: Option<Arc<dyn ConfigStore>>,
  /// Optional sink notified of events from executed plans.
  pub events: Option<Arc<dyn EventSink>>,
}

struct Inner {
  state: State,
  active: BTreeMap<String, ActiveRecord>,
}

struct ActiveRecord {
  version: String,
  generation: ArtifactGeneration,
  plugin: Box<dyn ActivePlugin>,
}

/// A generation retired by the manager whose artifact-host leases have not
/// drained yet. A requested removal waits for it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetiredGeneration {
  version: String,
  generation: u64,
  remove: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
  revision: u64,
  current: BTreeMap<String, String>,
  previous: BTreeMap<String, String>,
  /// Retired generations whose leases have not drained. A requested removal
  /// waits for its generation; [`Manager::reap`] completes it.
  #[serde(default)]
  retired: BTreeMap<String, Vec<RetiredGeneration>>,
  history: Vec<HistoryEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
  previous: State,
  request: Request,
}

/// The headless plugin manager.
pub struct Manager {
  root: PathBuf,
  host: Arc<ArtifactHost>,
  trust: PackageTrustPolicy,
  sources: Sources,
  lifecycle: Arc<dyn PluginLifecycle>,
  config: Option<Arc<dyn ConfigStore>>,
  events: Option<Arc<dyn EventSink>>,
  store: PackageStore,
  inner: Mutex<Inner>,
  busy: AtomicBool,
  next_plan: Mutex<u64>,
}

impl Manager {
  /// Open a manager, recovering an interrupted journal if present.
  pub fn open(config: ManagerConfig) -> Result<Self, ManagerError> {
    let ManagerConfig {
      root,
      host,
      trust,
      sources,
      lifecycle,
      config: config_store,
      events,
    } = config;
    fs::create_dir_all(&root).map_err(io_error)?;
    let store = PackageStore::open(root.join("packages"))?;
    // Opening reads and possibly recovers durable state. Serialize it with
    // mutations from other manager instances on the same root so recovery
    // cannot race an execute or reap.
    let _lock = StateLock::acquire(&root)?;
    let state = load_state(&root)?;
    let manager = Self {
      root,
      host,
      trust,
      sources,
      lifecycle,
      config: config_store,
      events,
      store,
      inner: Mutex::new(Inner {
        state,
        active: BTreeMap::new(),
      }),
      busy: AtomicBool::new(false),
      next_plan: Mutex::new(0),
    };
    manager.recover_journal()?;
    Ok(manager)
  }

  /// The immutable package store.
  pub fn store(&self) -> &PackageStore {
    &self.store
  }

  /// The artifact host.
  pub fn host(&self) -> &Arc<ArtifactHost> {
    &self.host
  }

  /// Discover and verify packages from configured sources without loading
  /// native code. No artifact host generation is prepared.
  pub fn scan_sources(&self) -> Result<Vec<ScannedPackage>, ManagerError> {
    let candidates = self.sources.scan()?;
    let installed = self.store.installed()?;
    let manifests = scanned_manifests(&candidates, &installed);
    let preferred = preferred_manifests(&self.state(), &installed);
    let mut scanned = Vec::with_capacity(candidates.len());
    for candidate in &candidates {
      let directory = candidate
        .directory
        .as_ref()
        .ok_or_else(|| ManagerError::InvalidRequest("candidate has no local directory".into()))?;
      let local = read_local_package(directory)?;
      let report = verify_local_package(&local, &self.trust)?;
      let dependency_status =
        dependency_status_for(&local.manifest, &manifests, &preferred, &installed);
      scanned.push(ScannedPackage {
        id: local.manifest.id.clone(),
        version: local.manifest.version.to_string(),
        source: candidate.source.clone(),
        manifest: ManifestSummary {
          entries: local.manifest.entries.clone(),
          capabilities: local.manifest.capabilities.clone(),
          dependencies: local.manifest.dependencies.clone(),
          conflicts: local.manifest.conflicts.clone(),
        },
        abi_ok: abi_compatible(&local.manifest),
        allowed: report.allowed(),
        report: VerificationReportRecord::from(&report),
        dependency_status,
      });
    }
    Ok(scanned)
  }

  /// Return the snapshot view for one artifact ID.
  pub fn inspect(&self, id: &str) -> Result<PluginView, ManagerError> {
    self
      .snapshot()?
      .into_iter()
      .find(|view| view.id == id)
      .ok_or_else(|| ManagerError::NotInstalled(id.to_owned()))
  }

  fn state(&self) -> State {
    self.inner.lock().expect("manager state lock").state.clone()
  }

  /// Refresh in-memory state from disk when no operation holds the state
  /// lock. Another manager may have committed since this one last looked.
  /// A busy lock leaves the cached state in place; the next `execute` will
  /// re-read durable state and detect stale plans.
  fn refresh_if_idle(&self) {
    let Ok(_lock) = StateLock::acquire(&self.root) else {
      return;
    };
    if let Ok(state) = load_state(&self.root) {
      self.inner.lock().expect("manager state lock").state = state;
    }
  }

  fn recover_journal(&self) -> Result<(), ManagerError> {
    let path = self.root.join("journal.json");
    let Ok(bytes) = fs::read(&path) else {
      return Ok(());
    };
    // A damaged journal is not silently discarded: an operator must decide
    // whether to inspect or remove it before the manager can proceed.
    let journal: Journal = serde_json::from_slice(&bytes).map_err(|error| {
      ManagerError::RecoveryRequired(format!(
        "{}: {error}; inspect or remove the journal before opening the manager",
        path.display()
      ))
    })?;
    let mut state = journal.previous;
    state.revision += 1;
    state.history.push(HistoryEntry {
      operation: "recover".into(),
      id: String::new(),
      version: None,
      succeeded: true,
      error_code: None,
      signer: None,
      payload_digest: None,
    });
    trim_history(&mut state.history);
    write_state(&self.root, &state)?;
    fs::remove_file(&path).map_err(io_error)?;
    let mut inner = self.inner.lock().expect("manager state lock");
    inner.state = state;
    Ok(())
  }

  /// Current state revision.
  pub fn revision(&self) -> u64 {
    self.state().revision
  }

  /// Read-only snapshot for a display layer.
  pub fn snapshot(&self) -> Result<Vec<PluginView>, ManagerError> {
    self.refresh_if_idle();
    let state = self.state();
    let installed = self.store.installed()?;
    let inner = self.inner.lock().expect("manager state lock");
    let mut views = BTreeMap::new();
    for record in &installed {
      let id = record.manifest.id.clone();
      let view = views.entry(id.clone()).or_insert_with(|| PluginView {
        id: id.clone(),
        installed: Vec::new(),
        current: None,
        previous: None,
        active: false,
        generation: None,
        leases: None,
        source: None,
        verification: None,
        capabilities: Vec::new(),
        entries: Vec::new(),
        dependencies: Vec::new(),
        config_schema: None,
        pending_retirement: false,
        last_operation: None,
      });
      view.installed.push(record.manifest.version.to_string());
      if state.current.get(&id) == Some(&record.manifest.version.to_string()) {
        view.current = Some(record.manifest.version.to_string());
        view.source = Some(record.source.clone());
        view.verification = Some(record.report.clone());
        view.capabilities = record.manifest.capabilities.clone();
        view.entries = record.manifest.entries.clone();
        view.dependencies = record.manifest.dependencies.clone();
        view.config_schema = record.manifest.config.clone();
      }
      if state.previous.get(&id) == Some(&record.manifest.version.to_string()) {
        view.previous = Some(record.manifest.version.to_string());
      }
      if state
        .retired
        .get(&id)
        .is_some_and(|entries| !entries.is_empty())
      {
        view.pending_retirement = true;
      }
      view.last_operation = state
        .history
        .iter()
        .rev()
        .find(|entry| entry.id == id)
        .cloned();
    }
    for (id, active) in &inner.active {
      if let Some(view) = views.get_mut(id) {
        view.active = true;
        view.generation = Some(active.generation.get());
        view.leases = Some(
          self
            .host
            .leases(
              &ArtifactId::new(id.clone()).map_err(abi_error)?,
              active.generation,
            )
            .unwrap_or(0),
        );
      }
    }
    Ok(views.into_values().collect())
  }

  /// List installed packages for a display layer. This is an alias for
  /// [`Manager::snapshot`].
  pub fn list(&self) -> Result<Vec<PluginView>, ManagerError> {
    self.snapshot()
  }

  /// List installed packages.
  pub fn installed(&self) -> Result<Vec<InstalledPackage>, ManagerError> {
    Ok(self.store.installed()?)
  }

  /// Build a side-effect-free plan.
  pub fn plan(&self, request: Request) -> Result<Plan, ManagerError> {
    self.refresh_if_idle();
    let state = self.state();
    // Configuration planning is independent of package sources: it opens the
    // configured document, applies the edits to a copy, and validates the
    // result. Nothing is saved and no source is scanned.
    if let Request::Configure { id, edits } = &request {
      self.preflight_config(id, edits)?;
      let step = Step::Configure {
        id: id.clone(),
        edits: edits.clone(),
      };
      let plan_id = self.next_plan_id(state.revision);
      return Ok(Plan {
        id: plan_id,
        revision: state.revision,
        request,
        steps: vec![step],
        packages: Vec::new(),
        confirmations: Vec::new(),
        warnings: Vec::new(),
      });
    }
    let installed = self.store.installed()?;
    let candidates = self.sources.scan()?;
    let manifests = candidate_manifests(&candidates, &installed);
    let preferred = preferred_manifests(&state, &installed);
    let mut packages: Vec<PlannedPackage> = Vec::new();
    let mut steps: Vec<Step> = Vec::new();
    let mut confirmations = BTreeSet::new();
    let mut warnings: Vec<String> = Vec::new();

    let installed_manifest =
      |id: &str, version: Option<&str>| -> Result<InstalledPackage, ManagerError> {
        let matches: Vec<&InstalledPackage> = installed
          .iter()
          .filter(|record| {
            record.manifest.id == id
              && version.is_none_or(|version| record.manifest.version.to_string() == version)
          })
          .collect();
        let Some(record) = matches
          .iter()
          .max_by(|left, right| left.manifest.version.cmp(&right.manifest.version))
        else {
          return Err(ManagerError::NotInstalled(id.to_owned()));
        };
        Ok((*record).clone())
      };

    match &request {
      Request::Install { id, version } => {
        let (manifest, _directory) = select_candidate(&candidates, id, version.as_deref())?;
        let resolved = resolve_preferring(
          &[Dependency {
            id: id.clone(),
            requirement: format!("={}", manifest.version),
          }],
          &manifests,
          &preferred,
        )?;
        check_conflicts(&resolved, &installed)?;
        for manifest in &resolved {
          add_install_package(
            &self.trust,
            &candidates,
            &installed,
            manifest,
            &mut packages,
            &mut steps,
            &mut warnings,
          )?;
        }
      }
      Request::Update { id } => {
        let current_version = match state.current.get(id) {
          Some(version) => version
            .parse::<Version>()
            .map_err(|error| ManagerError::InvalidRequest(error.to_string()))?,
          None => installed_manifest(id, None)?.manifest.version,
        };
        let matching: Vec<Candidate> = candidates
          .iter()
          .filter(|candidate| {
            candidate.manifest.id == *id && candidate.manifest.version > current_version
          })
          .cloned()
          .collect();
        if matching.is_empty() {
          return Err(ManagerError::InvalidRequest(format!(
            "no update is available for `{id}`"
          )));
        }
        let (manifest, _directory) = select_matching(&matching, id, None)?;
        let resolved = resolve_preferring(
          &[Dependency {
            id: id.clone(),
            requirement: format!("={}", manifest.version),
          }],
          &manifests,
          &preferred,
        )?;
        check_conflicts(&resolved, &installed)?;
        for manifest in &resolved {
          add_activation_package(
            &self.trust,
            &candidates,
            &installed,
            manifest,
            &mut packages,
            &mut steps,
            &mut warnings,
          )?;
        }
        for manifest in &resolved {
          steps.push(Step::Activate {
            id: manifest.id.clone(),
            version: manifest.version.to_string(),
          });
          confirmations.insert(Confirmation::NativeLoad);
        }
      }
      Request::Activate { id, version } => {
        let record = installed_manifest(id, version.as_deref())?;
        let resolved = resolve_preferring(
          &[Dependency {
            id: id.clone(),
            requirement: format!("={}", record.manifest.version),
          }],
          &manifests,
          &preferred,
        )?;
        check_conflicts(&resolved, &installed)?;
        for manifest in &resolved {
          add_activation_package(
            &self.trust,
            &candidates,
            &installed,
            manifest,
            &mut packages,
            &mut steps,
            &mut warnings,
          )?;
        }
        for manifest in &resolved {
          steps.push(Step::Activate {
            id: manifest.id.clone(),
            version: manifest.version.to_string(),
          });
          confirmations.insert(Confirmation::NativeLoad);
        }
      }
      Request::Deactivate { id } => {
        if !self.active_contains(id) {
          return Err(ManagerError::NotActive(id.clone()));
        }
        steps.push(Step::Deactivate { id: id.clone() });
      }
      Request::Rollback { id } => {
        let Some(previous) = state.previous.get(id) else {
          return Err(ManagerError::InvalidRequest(format!(
            "no previous version for `{id}`"
          )));
        };
        let record = installed_manifest(id, Some(previous))?;
        let resolved = resolve_preferring(
          &[Dependency {
            id: id.clone(),
            requirement: format!("={}", record.manifest.version),
          }],
          &manifests,
          &preferred,
        )?;
        check_conflicts(&resolved, &installed)?;
        for manifest in &resolved {
          add_activation_package(
            &self.trust,
            &candidates,
            &installed,
            manifest,
            &mut packages,
            &mut steps,
            &mut warnings,
          )?;
        }
        for manifest in &resolved {
          steps.push(Step::Activate {
            id: manifest.id.clone(),
            version: manifest.version.to_string(),
          });
          confirmations.insert(Confirmation::NativeLoad);
        }
      }
      Request::Uninstall { id, cascade } => {
        installed_manifest(id, None)?;
        let dependents = reverse_dependents(&installed, id);
        if !dependents.is_empty() && !cascade {
          return Err(ManagerError::ReverseDependency(format!(
            "installed packages depend on `{id}`: {}",
            dependents.join(", ")
          )));
        }
        // Uninstall removes every installed version of the target and, for a
        // cascade, every version of each transitive dependent. Deactivate
        // everything active first, then remove leaves before their
        // dependencies.
        let mut targets: Vec<&str> = dependents.iter().map(String::as_str).collect();
        targets.push(id.as_str());
        for target in &targets {
          if self.active_contains(target) {
            steps.push(Step::Deactivate {
              id: (*target).to_owned(),
            });
          }
        }
        for target in &targets {
          let mut versions: Vec<String> = installed
            .iter()
            .filter(|record| record.manifest.id == *target)
            .map(|record| record.manifest.version.to_string())
            .collect();
          versions.sort_by(|left, right| right.cmp(left));
          for version in versions {
            steps.push(Step::Remove {
              id: (*target).to_owned(),
              version,
            });
            confirmations.insert(Confirmation::RemovePackage);
          }
        }
      }
      // Configuration planning returns above without scanning sources.
      Request::Configure { .. } => unreachable!("configure returned before source scan"),
    }

    let plan_id = self.next_plan_id(state.revision);
    Ok(Plan {
      id: plan_id,
      revision: state.revision,
      request,
      steps,
      packages,
      confirmations: confirmations.into_iter().collect(),
      warnings,
    })
  }

  fn active_contains(&self, id: &str) -> bool {
    self
      .inner
      .lock()
      .expect("manager state lock")
      .active
      .contains_key(id)
  }

  fn active_version(&self, id: &str) -> Option<String> {
    self
      .inner
      .lock()
      .expect("manager state lock")
      .active
      .get(id)
      .map(|active| active.version.clone())
  }

  /// Apply configuration edits through the configured store, validate the
  /// result against the installed schema, and save only when validation
  /// succeeds. Returns the redacted value, the change event, and the history
  /// entry; no secret value appears in either.
  fn apply_config_edits(
    &self,
    id: &str,
    edits: &[ConfigEdit],
  ) -> Result<(Value, Event, HistoryEntry), ManagerError> {
    let record = self.current_record(id)?;
    let store = self
      .config
      .as_ref()
      .ok_or_else(|| ManagerError::InvalidRequest("no configuration store is configured".into()))?;
    let binding = ConfigBinding::new(id);
    let mut document = store.open(&binding)?;
    document.apply(edits)?;
    let value = document.read(&ConfigPath::empty())?;
    validate_config(&record, &value)?;
    store.save(&binding, document.as_ref())?;
    let redacted = record
      .manifest
      .config
      .as_ref()
      .map_or_else(|| value.clone(), |schema| schema.redact(&value));
    let event = Event {
      code: "configured".into(),
      id: id.to_owned(),
      version: Some(record.manifest.version.to_string()),
      message: format!("configuration updated for {id}"),
    };
    let entry = HistoryEntry {
      operation: "configure".into(),
      id: id.to_owned(),
      version: Some(record.manifest.version.to_string()),
      succeeded: true,
      error_code: None,
      signer: record.report.signer.clone(),
      payload_digest: Some(record.report.payload_digest.clone()),
    };
    Ok((redacted, event, entry))
  }

  fn next_plan_id(&self, revision: u64) -> String {
    let mut next = self.next_plan.lock().expect("plan counter");
    *next += 1;
    format!("{revision}-{next}")
  }

  /// Validate configuration edits without saving. Opens the configured
  /// document, applies the edits to a copy, validates the result against the
  /// installed schema, and discards the copy.
  fn preflight_config(&self, id: &str, edits: &[ConfigEdit]) -> Result<(), ManagerError> {
    let record = self.current_record(id)?;
    let store = self
      .config
      .as_ref()
      .ok_or_else(|| ManagerError::InvalidRequest("no configuration store is configured".into()))?;
    let binding = ConfigBinding::new(id);
    let mut document = store.open(&binding)?;
    document.apply(edits)?;
    let value = document.read(&ConfigPath::empty())?;
    validate_config(&record, &value)
  }

  /// Execute a plan that still matches current state and has approval for
  /// every confirmation.
  pub fn execute(
    &self,
    plan: &Plan,
    approval: Option<&Approval>,
  ) -> Result<OperationResult, ManagerError> {
    if self
      .busy
      .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
      .is_err()
    {
      return Err(ManagerError::Busy);
    }
    let _busy = BusyGuard(&self.busy);
    let _lock = StateLock::acquire(&self.root)?;
    // Another manager may have committed while this one held stale memory.
    // Re-read durable state under the lock so stale plans are detected across
    // manager instances, not only within one instance.
    let previous_state = load_state(&self.root)?;
    self.inner.lock().expect("manager state lock").state = previous_state.clone();
    if plan.revision != previous_state.revision {
      return Err(ManagerError::StalePlan);
    }
    self.check_approval(plan, approval)?;
    for package in &plan.packages {
      if !package.allowed {
        return Err(ManagerError::PolicyDenied(format!(
          "{} {}: {}",
          package.manifest.id,
          package.manifest.version,
          package.report.reasons.join("; ")
        )));
      }
    }
    self.write_journal(&previous_state, &plan.request)?;
    let mut events = Vec::new();
    let result = self.run_steps(plan, approval.is_some(), &mut events);
    match result {
      Ok(history) => {
        let mut state = self.inner.lock().expect("manager state lock").state.clone();
        state.revision = previous_state.revision + 1;
        // Keep the entries for the result; `append` would drain them.
        state.history.extend(history.iter().cloned());
        trim_history(&mut state.history);
        write_state(&self.root, &state)?;
        self.inner.lock().expect("manager state lock").state = state.clone();
        let _ = fs::remove_file(self.root.join("journal.json"));
        if let Some(sink) = &self.events {
          for event in &events {
            // A sink failure is isolated so it cannot poison manager state.
            let _ = catch_unwind(AssertUnwindSafe(|| sink.emit(event)));
          }
        }
        Ok(OperationResult {
          revision: state.revision,
          events,
          history,
        })
      }
      Err(error) => {
        let mut state = self.inner.lock().expect("manager state lock").state.clone();
        state.revision = previous_state.revision + 1;
        state.history.push(HistoryEntry {
          operation: request_code(&plan.request).into(),
          id: request_id(&plan.request).to_owned(),
          version: None,
          succeeded: false,
          error_code: Some(error.code().into()),
          signer: None,
          payload_digest: None,
        });
        trim_history(&mut state.history);
        write_state(&self.root, &state)?;
        self.inner.lock().expect("manager state lock").state = state;
        let _ = fs::remove_file(self.root.join("journal.json"));
        Err(error)
      }
    }
  }

  fn check_approval(&self, plan: &Plan, approval: Option<&Approval>) -> Result<(), ManagerError> {
    let required: BTreeSet<Confirmation> = plan.confirmations.iter().copied().collect();
    let Some(approval) = approval else {
      if required.is_empty() {
        return Ok(());
      }
      return Err(ManagerError::ConfirmationRequired(format!(
        "{:?}",
        required
      )));
    };
    if approval.plan_id != plan.id || approval.revision != plan.revision {
      return Err(ManagerError::ConfirmationRequired(
        "approval does not match this plan".into(),
      ));
    }
    let granted: BTreeSet<Confirmation> = approval.confirmations.iter().copied().collect();
    if !required.is_subset(&granted) {
      return Err(ManagerError::ConfirmationRequired(format!(
        "missing confirmations: {:?}",
        required.difference(&granted).collect::<Vec<_>>()
      )));
    }
    Ok(())
  }

  fn write_journal(&self, previous: &State, request: &Request) -> Result<(), ManagerError> {
    // The journal records the operation for recovery and audit, not its
    // payload. Configuration edits may contain host-supplied secrets, so the
    // persisted request keeps the operation and target but drops edit values.
    // Recovery restores the previous state and does not reapply edits.
    let request = journal_request(request);
    let journal = Journal {
      previous: previous.clone(),
      request,
    };
    let path = self.root.join("journal.json");
    let temporary = self.root.join("journal.json.tmp");
    fs::write(
      &temporary,
      serde_json::to_vec_pretty(&journal).map_err(|error| ManagerError::Io(error.to_string()))?,
    )
    .map_err(io_error)?;
    File::open(&temporary)
      .and_then(|file| file.sync_all())
      .map_err(io_error)?;
    fs::rename(&temporary, &path).map_err(io_error)
  }

  fn run_steps(
    &self,
    plan: &Plan,
    approved: bool,
    events: &mut Vec<Event>,
  ) -> Result<Vec<HistoryEntry>, ManagerError> {
    let mut history = Vec::new();
    for step in &plan.steps {
      match step {
        Step::Install { id, version } => {
          let package = plan
            .packages
            .iter()
            .find(|package| {
              package.manifest.id == *id && package.manifest.version.to_string() == *version
            })
            .ok_or_else(|| ManagerError::InvalidRequest("plan is missing a package".into()))?;
          let local = self.verify_planned_package(package)?;
          let report = verify_local_package(&local, &self.trust)?;
          if !report.allowed() {
            return Err(ManagerError::PolicyDenied(report.reasons.join("; ")));
          }
          self
            .store
            .install(&local, &report, package.source.clone())?;
          events.push(Event {
            code: "installed".into(),
            id: id.clone(),
            version: Some(version.clone()),
            message: format!("installed {id} {version}"),
          });
          history.push(HistoryEntry {
            operation: "install".into(),
            id: id.clone(),
            version: Some(version.clone()),
            succeeded: true,
            error_code: None,
            signer: report.signer.clone(),
            payload_digest: Some(report.payload_digest.clone()),
          });
        }
        Step::Activate { id, version } => {
          self.activate(id, version, approved, events, &mut history)?;
        }
        Step::Deactivate { id } => {
          self.deactivate(id, events, &mut history)?;
        }
        Step::Configure { id, edits } => {
          let (_, event, entry) = self.apply_config_edits(id, edits)?;
          events.push(event);
          history.push(entry);
        }
        Step::Remove { id, version } => {
          // Runtime retirement precedes removal. A hand-built plan that tries
          // to remove the active generation without deactivating it is
          // refused rather than deleting files under a loaded library.
          if self.active_version(id).as_deref() == Some(version.as_str()) {
            return Err(ManagerError::CurrentPackage(format!(
              "{id} {version} is active; deactivate it before removal"
            )));
          }
          let artifact_id = ArtifactId::new(id.clone()).map_err(abi_error)?;
          let parsed = version
            .parse::<Version>()
            .map_err(|error| ManagerError::InvalidRequest(error.to_string()))?;
          if self.version_has_outstanding_leases(id, version) {
            // The generation is still held by a lease. Do not delete store
            // files under a loaded library; remember the request and let
            // `reap` complete it once the lease drains.
            self.mark_removal_pending(id, version);
            events.push(Event {
              code: "removal_pending".into(),
              id: id.clone(),
              version: Some(version.clone()),
              message: format!("removal of {id} {version} is pending lease drain"),
            });
            history.push(HistoryEntry {
              operation: "remove_pending".into(),
              id: id.clone(),
              version: Some(version.clone()),
              succeeded: true,
              error_code: None,
              signer: None,
              payload_digest: None,
            });
            continue;
          }
          self.store.remove(&artifact_id, &parsed)?;
          self.forget_version(id, version);
          events.push(Event {
            code: "removed".into(),
            id: id.clone(),
            version: Some(version.clone()),
            message: format!("removed {id} {version}"),
          });
          history.push(HistoryEntry {
            operation: "remove".into(),
            id: id.clone(),
            version: Some(version.clone()),
            succeeded: true,
            error_code: None,
            signer: None,
            payload_digest: None,
          });
        }
      }
    }
    Ok(history)
  }

  fn verify_planned_package(&self, package: &PlannedPackage) -> Result<LocalPackage, ManagerError> {
    let Some(directory) = &package.directory else {
      return Err(ManagerError::InvalidRequest(
        "planned package has no source directory".into(),
      ));
    };
    let local = read_local_package(directory)?;
    if local.manifest != package.manifest {
      return Err(ManagerError::StalePlan);
    }
    Ok(local)
  }

  /// Complete pending removals whose artifact-host leases have drained.
  ///
  /// A retirement recorded by an activation, deactivation, or removal step
  /// is reaped once its generation reports zero leases.
  /// Nothing is deleted while any lease remains. Reaping is idempotent and
  /// reports the `removed` events it completed; it is a no-op when nothing is
  /// pending.
  pub fn reap(&self) -> Result<Vec<Event>, ManagerError> {
    if self
      .busy
      .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
      .is_err()
    {
      return Err(ManagerError::Busy);
    }
    let _busy = BusyGuard(&self.busy);
    let _lock = StateLock::acquire(&self.root)?;
    let state = load_state(&self.root)?;
    self.inner.lock().expect("manager state lock").state = state.clone();
    let retired = state.retired.clone();
    if retired.is_empty() {
      return Ok(Vec::new());
    }
    let mut state = state;
    let mut changed = false;
    let mut events = Vec::new();
    let mut history = Vec::new();
    for (id, entries) in retired {
      let artifact_id = ArtifactId::new(id.clone()).map_err(abi_error)?;
      let mut remaining = Vec::new();
      for entry in entries {
        let generation = ArtifactGeneration::from_u64(entry.generation);
        if self.host.leases(&artifact_id, generation).unwrap_or(0) > 0 {
          remaining.push(entry);
          continue;
        }
        changed = true;
        if entry.remove {
          let version = entry
            .version
            .parse::<Version>()
            .map_err(|error| ManagerError::InvalidRequest(error.to_string()))?;
          match self.store.remove(&artifact_id, &version) {
            Ok(()) => {}
            // Already removed by an earlier reaper or an interrupted run.
            Err(DistributionError::NotInstalled(_)) => {}
            Err(error) => return Err(error.into()),
          }
          events.push(Event {
            code: "removed".into(),
            id: id.clone(),
            version: Some(entry.version.clone()),
            message: format!("removed {id} {}", entry.version),
          });
          history.push(HistoryEntry {
            operation: "remove".into(),
            id: id.clone(),
            version: Some(entry.version.clone()),
            succeeded: true,
            error_code: None,
            signer: None,
            payload_digest: None,
          });
        }
      }
      if remaining.is_empty() {
        state.retired.remove(&id);
      } else {
        state.retired.insert(id, remaining);
      }
    }
    if changed || !events.is_empty() {
      state.revision += 1;
      state.history.append(&mut history);
      trim_history(&mut state.history);
      write_state(&self.root, &state)?;
      self.inner.lock().expect("manager state lock").state = state;
      if let Some(sink) = &self.events {
        for event in &events {
          let _ = catch_unwind(AssertUnwindSafe(|| sink.emit(event)));
        }
      }
    }
    Ok(events)
  }

  fn record_retirement(
    &self,
    id: &str,
    version: &str,
    generation: ArtifactGeneration,
    remove: bool,
  ) {
    let artifact_id = match ArtifactId::new(id.to_owned()) {
      Ok(artifact_id) => artifact_id,
      Err(_) => return,
    };
    if self.host.leases(&artifact_id, generation).unwrap_or(0) == 0 {
      return;
    }
    let mut inner = self.inner.lock().expect("manager state lock");
    let entries = inner.state.retired.entry(id.to_owned()).or_default();
    if let Some(existing) = entries
      .iter_mut()
      .find(|entry| entry.generation == generation.get())
    {
      existing.remove |= remove;
      return;
    }
    entries.push(RetiredGeneration {
      version: version.to_owned(),
      generation: generation.get(),
      remove,
    });
  }

  fn version_has_outstanding_leases(&self, id: &str, version: &str) -> bool {
    let artifact_id = match ArtifactId::new(id.to_owned()) {
      Ok(artifact_id) => artifact_id,
      Err(_) => return false,
    };
    let state = self.state();
    state.retired.get(id).is_some_and(|entries| {
      entries.iter().any(|entry| {
        entry.version == version
          && self
            .host
            .leases(&artifact_id, ArtifactGeneration::from_u64(entry.generation))
            .unwrap_or(0)
            > 0
      })
    })
  }

  fn mark_removal_pending(&self, id: &str, version: &str) {
    let mut inner = self.inner.lock().expect("manager state lock");
    if let Some(entries) = inner.state.retired.get_mut(id) {
      for entry in entries.iter_mut().filter(|entry| entry.version == version) {
        entry.remove = true;
      }
    }
    if inner.state.current.get(id) == Some(&version.to_owned()) {
      inner.state.current.remove(id);
    }
    if inner.state.previous.get(id) == Some(&version.to_owned()) {
      inner.state.previous.remove(id);
    }
  }

  fn forget_version(&self, id: &str, version: &str) {
    let mut inner = self.inner.lock().expect("manager state lock");
    if inner.state.current.get(id) == Some(&version.to_owned()) {
      inner.state.current.remove(id);
    }
    if inner.state.previous.get(id) == Some(&version.to_owned()) {
      inner.state.previous.remove(id);
    }
    if let Some(entries) = inner.state.retired.get_mut(id) {
      entries.retain(|entry| entry.version != version);
      if entries.is_empty() {
        inner.state.retired.remove(id);
      }
    }
  }

  fn activate(
    &self,
    id: &str,
    version: &str,
    approved: bool,
    events: &mut Vec<Event>,
    history: &mut Vec<HistoryEntry>,
  ) -> Result<(), ManagerError> {
    let installed = self.store.installed()?;
    let record = installed
      .iter()
      .find(|record| record.manifest.id == id && record.manifest.version.to_string() == version)
      .ok_or_else(|| ManagerError::NotInstalled(id.to_owned()))?;
    if !record.report.allowed {
      return Err(ManagerError::PolicyDenied(format!(
        "installed record for {id} {version} is not verified"
      )));
    }
    record
      .manifest
      .abi
      .validate()
      .map_err(|error| ManagerError::AbiMismatch(error.to_string()))?;
    let artifact_id = ArtifactId::new(id.to_owned()).map_err(abi_error)?;
    let generation_id = self
      .inner
      .lock()
      .expect("manager state lock")
      .active
      .get(id)
      .map(|active| (active.version.clone(), active.generation));
    if generation_id
      .as_ref()
      .is_some_and(|(active_version, _)| active_version == version)
    {
      return Ok(());
    }
    let payload_path = self
      .store
      .payload_path(&artifact_id, &record.manifest.version);
    let descriptor = ArtifactDescriptor {
      id: artifact_id.clone(),
      version: record.manifest.version.to_string(),
      abi: record.manifest.abi.clone(),
      entries: record.manifest.entries.clone(),
      source: ArtifactSource {
        path: Some(payload_path.clone()),
        digest: Some(record.manifest.payload.digest.clone()),
        user_authorized: approved,
      },
    };
    let (generation, prepare_lease) = self.host.prepare(descriptor).map_err(artifact_error)?;
    self
      .host
      .publish(&artifact_id, generation)
      .map_err(|error| {
        let _ = self.host.retire(&artifact_id, generation);
        artifact_error(error)
      })?;
    let request = ActivationRequest {
      id: artifact_id.clone(),
      version: record.manifest.version.clone(),
      manifest: record.manifest.clone(),
      payload_path,
      host: Arc::clone(&self.host),
      generation,
    };
    let plugin = match self.lifecycle.activate(request) {
      Ok(plugin) => plugin,
      Err(error) => {
        let _ = self.host.retire(&artifact_id, generation);
        self.restore_previous_generation(id);
        drop(prepare_lease);
        return Err(error);
      }
    };
    // Release the manager's own prepare lease before checking: only a lease
    // held by the lifecycle proves the plugin is active. The prepare lease
    // would otherwise mask a lifecycle that took none.
    drop(prepare_lease);
    let leases = self.host.leases(&artifact_id, generation).unwrap_or(0);
    if leases == 0 {
      let _ = plugin.deactivate();
      let _ = self.host.retire(&artifact_id, generation);
      self.restore_previous_generation(id);
      return Err(ManagerError::Lifecycle(
        "lifecycle adapter did not hold an artifact lease".into(),
      ));
    }
    let mut inner = self.inner.lock().expect("manager state lock");
    let previous_active = inner.active.insert(
      id.to_owned(),
      ActiveRecord {
        version: version.to_owned(),
        generation,
        plugin,
      },
    );
    let previous_current = inner
      .state
      .current
      .insert(id.to_owned(), version.to_owned());
    match previous_current {
      Some(previous) => {
        inner.state.previous.insert(id.to_owned(), previous);
      }
      None => {
        // No earlier selection: rollback has nothing to return to.
        inner.state.previous.remove(id);
      }
    }
    if let Some(entries) = inner.state.retired.get_mut(id) {
      // Reactivating a version that was awaiting removal cancels the
      // removal: the package is selected again.
      for entry in entries.iter_mut().filter(|entry| entry.version == version) {
        entry.remove = false;
      }
    }
    drop(inner);
    if let Some(previous) = previous_active {
      let _ = previous.plugin.deactivate();
      let previous_id = ArtifactId::new(id.to_owned()).map_err(abi_error)?;
      let _ = self.host.retire(&previous_id, previous.generation);
      self.record_retirement(id, &previous.version, previous.generation, false);
    }
    events.push(Event {
      code: "activated".into(),
      id: id.to_owned(),
      version: Some(version.to_owned()),
      message: format!("activated {id} {version}"),
    });
    history.push(HistoryEntry {
      operation: "activate".into(),
      id: id.to_owned(),
      version: Some(version.to_owned()),
      succeeded: true,
      error_code: None,
      signer: record.report.signer.clone(),
      payload_digest: Some(record.report.payload_digest.clone()),
    });
    Ok(())
  }

  fn restore_previous_generation(&self, id: &str) {
    let previous = {
      let inner = self.inner.lock().expect("manager state lock");
      inner.active.get(id).map(|active| active.generation)
    };
    if let (Some(generation), Ok(artifact_id)) = (previous, ArtifactId::new(id.to_owned())) {
      let _ = self.host.publish(&artifact_id, generation);
    }
  }

  fn deactivate(
    &self,
    id: &str,
    events: &mut Vec<Event>,
    history: &mut Vec<HistoryEntry>,
  ) -> Result<(), ManagerError> {
    let active = {
      let mut inner = self.inner.lock().expect("manager state lock");
      inner.active.remove(id)
    };
    let Some(active) = active else {
      return Ok(());
    };
    let result = active.plugin.deactivate();
    let artifact_id = ArtifactId::new(id.to_owned()).map_err(abi_error)?;
    let _ = self.host.retire(&artifact_id, active.generation);
    {
      let mut inner = self.inner.lock().expect("manager state lock");
      inner.state.current.remove(id);
    }
    self.record_retirement(id, &active.version, active.generation, false);
    result?;
    events.push(Event {
      code: "deactivated".into(),
      id: id.to_owned(),
      version: Some(active.version.clone()),
      message: format!("deactivated {id} {}", active.version),
    });
    history.push(HistoryEntry {
      operation: "deactivate".into(),
      id: id.to_owned(),
      version: Some(active.version),
      succeeded: true,
      error_code: None,
      signer: None,
      payload_digest: None,
    });
    Ok(())
  }

  /// Read a plugin's configuration through the generic store and schema.
  /// Secret fields are redacted.
  pub fn read_config(&self, id: &str) -> Result<Value, ManagerError> {
    let record = self.current_record(id)?;
    let Some(schema) = &record.manifest.config else {
      return Err(ManagerError::InvalidRequest(format!(
        "package `{id}` declares no configuration schema"
      )));
    };
    let store = self
      .config
      .as_ref()
      .ok_or_else(|| ManagerError::InvalidRequest("no configuration store is configured".into()))?;
    let document = store.open(&ConfigBinding::new(id))?;
    let value = document.read(&ConfigPath::empty())?;
    Ok(schema.redact(&value))
  }

  /// Apply generic configuration edits transactionally, validate them against
  /// the installed schema, and save through the configured store.
  pub fn write_config(&self, id: &str, edits: &[ConfigEdit]) -> Result<Value, ManagerError> {
    if self
      .busy
      .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
      .is_err()
    {
      return Err(ManagerError::Busy);
    }
    let _busy = BusyGuard(&self.busy);
    let _lock = StateLock::acquire(&self.root)?;
    let previous = load_state(&self.root)?;
    self.inner.lock().expect("manager state lock").state = previous.clone();
    // Record the intent like any other mutation. The journal never holds edit
    // values; recovery restores the previous state and does not replay them.
    self.write_journal(
      &previous,
      &Request::Configure {
        id: id.to_owned(),
        edits: edits.to_vec(),
      },
    )?;
    let (redacted, event, entry) = match self.apply_config_edits(id, edits) {
      Ok(applied) => applied,
      Err(error) => {
        // The write failed before saving; the intent journal is no longer
        // needed and the previous state stands.
        let _ = fs::remove_file(self.root.join("journal.json"));
        return Err(error);
      }
    };
    let mut state = previous;
    state.revision += 1;
    state.history.push(entry);
    trim_history(&mut state.history);
    write_state(&self.root, &state)?;
    self.inner.lock().expect("manager state lock").state = state;
    let _ = fs::remove_file(self.root.join("journal.json"));
    if let Some(sink) = &self.events {
      let _ = catch_unwind(AssertUnwindSafe(|| sink.emit(&event)));
    }
    Ok(redacted)
  }

  /// Durable operation history.
  pub fn history(&self) -> Vec<HistoryEntry> {
    self.refresh_if_idle();
    self.state().history
  }

  /// The most recent `limit` durable history entries, oldest first.
  pub fn history_page(&self, limit: usize) -> Vec<HistoryEntry> {
    let history = self.history();
    let skip = history.len().saturating_sub(limit);
    history.into_iter().skip(skip).collect()
  }

  fn current_record(&self, id: &str) -> Result<InstalledPackage, ManagerError> {
    let state = self.state();
    let installed = self.store.installed()?;
    let version = state.current.get(id).cloned();
    let record = installed
      .into_iter()
      .filter(|record| record.manifest.id == id)
      .filter(|record| {
        version
          .as_deref()
          .is_none_or(|version| record.manifest.version.to_string() == version)
      })
      .max_by(|left, right| left.manifest.version.cmp(&right.manifest.version));
    record.ok_or_else(|| ManagerError::NotInstalled(id.to_owned()))
  }
}

struct BusyGuard<'a>(&'a AtomicBool);

impl Drop for BusyGuard<'_> {
  fn drop(&mut self) {
    self.0.store(false, Ordering::SeqCst);
  }
}

struct StateLock {
  file: File,
}

impl StateLock {
  fn acquire(root: &Path) -> Result<Self, ManagerError> {
    let path = root.join("manager.lock");
    let file = OpenOptions::new()
      .create(true)
      .truncate(false)
      .write(true)
      .open(&path)
      .map_err(io_error)?;
    match file.try_lock() {
      Ok(()) => Ok(Self { file }),
      Err(std::fs::TryLockError::WouldBlock) => Err(ManagerError::Busy),
      Err(std::fs::TryLockError::Error(error)) => Err(io_error(error)),
    }
  }
}

impl Drop for StateLock {
  fn drop(&mut self) {
    let _ = self.file.unlock();
  }
}

fn io_error(error: std::io::Error) -> ManagerError {
  ManagerError::Io(error.to_string())
}

fn abi_error(error: fibrae_abi::AbiError) -> ManagerError {
  ManagerError::InvalidRequest(error.to_string())
}

fn artifact_error(error: fibrae_artifacts::ArtifactError) -> ManagerError {
  match error {
    fibrae_artifacts::ArtifactError::AbiMismatch(message) => ManagerError::AbiMismatch(message),
    fibrae_artifacts::ArtifactError::TrustDenied(message) => ManagerError::PolicyDenied(message),
    other => ManagerError::Artifact(other.to_string()),
  }
}

fn load_state(root: &Path) -> Result<State, ManagerError> {
  let path = root.join("state.json");
  match fs::read(&path) {
    Ok(bytes) => {
      let mut state: State = match serde_json::from_slice(&bytes) {
        Ok(state) => state,
        Err(error) => {
          let backup = root.join(STATE_BACKUP_FILE);
          if backup.exists() {
            return Err(ManagerError::RecoveryRequired(format!(
              "{}: {error}; a previous generation is available at {}",
              path.display(),
              backup.display()
            )));
          }
          return Err(ManagerError::CorruptState(format!(
            "{}: {error}",
            path.display()
          )));
        }
      };
      trim_history(&mut state.history);
      Ok(state)
    }
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
      // A missing current file with a previous generation present is not a
      // fresh manager: refuse to guess and require an operator to restore it.
      let backup = root.join(STATE_BACKUP_FILE);
      if backup.exists() {
        return Err(ManagerError::RecoveryRequired(format!(
          "{} is missing; a previous generation is available at {}",
          path.display(),
          backup.display()
        )));
      }
      Ok(State::default())
    }
    Err(error) => Err(io_error(error)),
  }
}

fn write_state(root: &Path, state: &State) -> Result<(), ManagerError> {
  let path = root.join("state.json");
  let bytes =
    serde_json::to_vec_pretty(state).map_err(|error| ManagerError::Io(error.to_string()))?;
  // Keep the previous generation before replacing the current one. The
  // backup is written atomically so a crash cannot leave it truncated.
  if path.exists() {
    let backup = root.join(STATE_BACKUP_FILE);
    let previous = fs::read(&path).map_err(io_error)?;
    write_atomic_file(&root.join(STATE_BACKUP_TMP), &backup, &previous)?;
  }
  write_atomic_file(&root.join(STATE_TMP), &path, &bytes)
}

const STATE_BACKUP_FILE: &str = "state.json.bak";
const STATE_BACKUP_TMP: &str = "state.json.bak.tmp";
const STATE_TMP: &str = "state.json.tmp";

fn write_atomic_file(
  temporary: &Path,
  destination: &Path,
  bytes: &[u8],
) -> Result<(), ManagerError> {
  fs::write(temporary, bytes).map_err(io_error)?;
  File::open(temporary)
    .and_then(|file| file.sync_all())
    .map_err(io_error)?;
  fs::rename(temporary, destination).map_err(io_error)
}

fn request_code(request: &Request) -> &'static str {
  match request {
    Request::Install { .. } => "install",
    Request::Update { .. } => "update",
    Request::Activate { .. } => "activate",
    Request::Deactivate { .. } => "deactivate",
    Request::Rollback { .. } => "rollback",
    Request::Uninstall { .. } => "uninstall",
    Request::Configure { .. } => "configure",
  }
}

fn request_id(request: &Request) -> &str {
  match request {
    Request::Install { id, .. }
    | Request::Update { id }
    | Request::Activate { id, .. }
    | Request::Deactivate { id }
    | Request::Rollback { id }
    | Request::Uninstall { id, .. }
    | Request::Configure { id, .. } => id,
  }
}

fn validate_config(record: &InstalledPackage, value: &Value) -> Result<(), ManagerError> {
  let Some(schema) = &record.manifest.config else {
    return Err(ManagerError::InvalidRequest(format!(
      "package `{}` declares no configuration schema",
      record.manifest.id
    )));
  };
  let diagnostics = schema.validate(value);
  if diagnostics.is_empty() {
    return Ok(());
  }
  Err(ManagerError::Config(format!(
    "configuration failed validation: {}",
    diagnostics
      .iter()
      .map(|diagnostic| format!("{}: {}", diagnostic.path, diagnostic.message))
      .collect::<Vec<_>>()
      .join("; ")
  )))
}

/// The request persisted in the recovery journal. Configuration edit values
/// may be host-supplied secrets and are never written to disk; the journal
/// keeps only the operation and target because recovery restores the previous
/// state and does not replay the request.
fn journal_request(request: &Request) -> Request {
  match request {
    Request::Configure { id, .. } => Request::Configure {
      id: id.clone(),
      edits: Vec::new(),
    },
    other => other.clone(),
  }
}

fn candidate_manifests(candidates: &[Candidate], installed: &[InstalledPackage]) -> Vec<Manifest> {
  // Installed packages and source candidates can describe the same version.
  // Identical duplicates collapse; differing candidates are both kept so
  // resolution reports the requested ID/version as ambiguous rather than
  // silently picking one. An installed copy wins when content matches so a
  // reinstall of identical content stays idempotent; differing source content
  // is kept so planning can surface an install step.
  let mut manifests: BTreeMap<(String, Version), Vec<Manifest>> = BTreeMap::new();
  for candidate in candidates {
    let key = (
      candidate.manifest.id.clone(),
      candidate.manifest.version.clone(),
    );
    let group = manifests.entry(key).or_default();
    if !group.contains(&candidate.manifest) {
      group.push(candidate.manifest.clone());
    }
  }
  for record in installed {
    let key = (record.manifest.id.clone(), record.manifest.version.clone());
    match manifests.get_mut(&key) {
      Some(existing) => {
        if existing.len() == 1 && existing[0] == record.manifest {
          // Identical content: the installed copy wins.
          existing[0] = record.manifest.clone();
        }
      }
      None => {
        manifests.insert(key, vec![record.manifest.clone()]);
      }
    }
  }
  manifests.into_values().flatten().collect()
}

fn scanned_manifests(candidates: &[Candidate], installed: &[InstalledPackage]) -> Vec<Manifest> {
  // Keep differing duplicates for the same id/version so resolution reports
  // them as ambiguous; identical duplicates collapse. Installed records fill
  // gaps for dependencies that are already installed.
  let mut groups: BTreeMap<(String, Version), Vec<Manifest>> = BTreeMap::new();
  for candidate in candidates {
    let key = (
      candidate.manifest.id.clone(),
      candidate.manifest.version.clone(),
    );
    let group = groups.entry(key).or_default();
    if !group.contains(&candidate.manifest) {
      group.push(candidate.manifest.clone());
    }
  }
  for record in installed {
    let key = (record.manifest.id.clone(), record.manifest.version.clone());
    groups
      .entry(key)
      .or_insert_with(|| vec![record.manifest.clone()]);
  }
  groups.into_values().flatten().collect()
}

fn dependency_status_for(
  manifest: &Manifest,
  manifests: &[Manifest],
  preferred: &[Manifest],
  installed: &[InstalledPackage],
) -> DependencyStatus {
  let resolved = resolve_preferring(
    &[Dependency {
      id: manifest.id.clone(),
      requirement: format!("={}", manifest.version),
    }],
    manifests,
    preferred,
  );
  match resolved.and_then(|resolved| check_conflicts(&resolved, installed)) {
    Ok(()) => DependencyStatus::Satisfied,
    Err(error) => DependencyStatus::from(error),
  }
}

fn check_conflicts(
  selected: &[Manifest],
  installed: &[InstalledPackage],
) -> Result<(), ResolutionError> {
  for manifest in selected {
    if manifest.conflicts.contains(&manifest.id) {
      return Err(ResolutionError::Conflict {
        left: manifest.id.clone(),
        right: manifest.id.clone(),
      });
    }
    for other in selected {
      if other.id == manifest.id {
        continue;
      }
      if manifest.conflicts.contains(&other.id) || other.conflicts.contains(&manifest.id) {
        return Err(ResolutionError::Conflict {
          left: manifest.id.clone(),
          right: other.id.clone(),
        });
      }
    }
    for record in installed {
      if record.manifest.id == manifest.id {
        continue;
      }
      if manifest.conflicts.contains(&record.manifest.id)
        || record.manifest.conflicts.contains(&manifest.id)
      {
        return Err(ResolutionError::Conflict {
          left: manifest.id.clone(),
          right: record.manifest.id.clone(),
        });
      }
    }
  }
  Ok(())
}

/// Installed manifests in preference order for resolution: the selected
/// current version first, then every other installed version, newest first.
/// Resolving against these keeps an installed selection stable when a source
/// also offers a higher version that still satisfies a dependency range.
fn preferred_manifests(state: &State, installed: &[InstalledPackage]) -> Vec<Manifest> {
  let mut ordered: Vec<&InstalledPackage> = installed.iter().collect();
  ordered.sort_by(|left, right| {
    let left_current =
      state.current.get(&left.manifest.id) == Some(&left.manifest.version.to_string());
    let right_current =
      state.current.get(&right.manifest.id) == Some(&right.manifest.version.to_string());
    right_current
      .cmp(&left_current)
      .then_with(|| right.manifest.version.cmp(&left.manifest.version))
      .then_with(|| left.manifest.id.cmp(&right.manifest.id))
  });
  ordered
    .into_iter()
    .map(|record| record.manifest.clone())
    .collect()
}

fn select_candidate(
  candidates: &[Candidate],
  id: &str,
  version: Option<&str>,
) -> Result<(Manifest, Option<PathBuf>), ManagerError> {
  let matching: Vec<Candidate> = candidates
    .iter()
    .filter(|candidate| {
      candidate.manifest.id == id
        && version.is_none_or(|version| candidate.manifest.version.to_string() == version)
    })
    .cloned()
    .collect();
  select_matching(&matching, id, version)
}

fn select_matching(
  matching: &[Candidate],
  id: &str,
  version: Option<&str>,
) -> Result<(Manifest, Option<PathBuf>), ManagerError> {
  let Some(highest) = matching
    .iter()
    .map(|candidate| candidate.manifest.version.clone())
    .max()
  else {
    return Err(ManagerError::InvalidRequest(format!(
      "no candidate for `{id}`{}",
      version.map_or_else(String::new, |version| format!(" {version}"))
    )));
  };
  let mut same_version = matching
    .iter()
    .filter(|candidate| candidate.manifest.version == highest);
  let Some(first) = same_version.next() else {
    return Err(ManagerError::InvalidRequest(format!(
      "no candidate for `{id}`{}",
      version.map_or_else(String::new, |version| format!(" {version}"))
    )));
  };
  for candidate in same_version {
    if candidate.manifest != first.manifest {
      return Err(ManagerError::Dependency(ResolutionError::Ambiguous {
        id: id.to_owned(),
        version: highest,
      }));
    }
  }
  Ok((first.manifest.clone(), first.directory.clone()))
}

fn add_install_package(
  trust: &PackageTrustPolicy,
  candidates: &[Candidate],
  installed: &[InstalledPackage],
  manifest: &Manifest,
  packages: &mut Vec<PlannedPackage>,
  steps: &mut Vec<Step>,
  warnings: &mut Vec<String>,
) -> Result<(), ManagerError> {
  let Some(candidate) = candidates.iter().find(|candidate| {
    candidate.manifest.id == manifest.id && candidate.manifest.version == manifest.version
  }) else {
    if installed.iter().any(|record| {
      record.manifest.id == manifest.id && record.manifest.version == manifest.version
    }) {
      // Already installed and no source candidate: nothing to install. Note
      // that the resolved dependency was satisfied by the installed set.
      warnings.push(format!(
        "dependency {} {} is satisfied by the installed package; no source candidate was found",
        manifest.id, manifest.version
      ));
      return Ok(());
    }
    return Err(ManagerError::Dependency(ResolutionError::Missing {
      id: manifest.id.clone(),
      requirement: format!("={}", manifest.version),
    }));
  };
  let directory = candidate
    .directory
    .clone()
    .ok_or_else(|| ManagerError::InvalidRequest("candidate has no local directory".into()))?;
  let local = read_local_package(&directory)?;
  if installed.iter().any(|record| {
    record.manifest.id == local.manifest.id
      && record.manifest.version == local.manifest.version
      && record.manifest == local.manifest
  }) {
    // Identical content is already installed; planning a reinstall is a no-op.
    return Ok(());
  }
  if installed.iter().any(|record| {
    record.manifest.id == local.manifest.id && record.manifest.version == local.manifest.version
  }) {
    // The store refuses conflicting reinstall; report it at plan time.
    return Err(ManagerError::InvalidRequest(format!(
      "{} {} is already installed with different content",
      local.manifest.id, local.manifest.version
    )));
  }
  let report = verify_local_package(&local, trust)?;
  // ABI/target compatibility is checked before anything is installed or
  // loaded. A mismatch is reported at plan time, not at activation.
  local
    .manifest
    .abi
    .validate()
    .map_err(|error| ManagerError::AbiMismatch(error.to_string()))?;
  let allowed = report.policy == PolicyDecision::Allowed;
  packages.push(PlannedPackage {
    manifest: local.manifest.clone(),
    source: candidate.source.clone(),
    directory: Some(directory),
    report: VerificationReportRecord::from(&report),
    allowed,
  });
  steps.push(Step::Install {
    id: manifest.id.clone(),
    version: manifest.version.to_string(),
  });
  Ok(())
}

fn planned_from_installed(record: &InstalledPackage) -> PlannedPackage {
  PlannedPackage {
    manifest: record.manifest.clone(),
    source: record.source.clone(),
    directory: None,
    report: record.report.clone(),
    allowed: record.report.allowed,
  }
}

/// Plan an activation prerequisite. A resolved package that is already
/// installed and matches its manifest needs no install step, but its
/// provenance is still reported in the plan's package list.
fn add_activation_package(
  trust: &PackageTrustPolicy,
  candidates: &[Candidate],
  installed: &[InstalledPackage],
  manifest: &Manifest,
  packages: &mut Vec<PlannedPackage>,
  steps: &mut Vec<Step>,
  warnings: &mut Vec<String>,
) -> Result<(), ManagerError> {
  if let Some(record) = installed.iter().find(|record| {
    record.manifest.id == manifest.id
      && record.manifest.version == manifest.version
      && &record.manifest == manifest
  }) {
    // Already installed with matching content: activation needs no install.
    packages.push(planned_from_installed(record));
    return Ok(());
  }
  add_install_package(
    trust, candidates, installed, manifest, packages, steps, warnings,
  )
}

fn trim_history(history: &mut Vec<HistoryEntry>) {
  let excess = history.len().saturating_sub(HISTORY_LIMIT);
  if excess > 0 {
    history.drain(..excess);
  }
}

fn reverse_dependents(installed: &[InstalledPackage], target: &str) -> Vec<String> {
  // Walk reverse edges transitively. The result is a reverse topological
  // order: a dependent with no remaining dependents of its own comes first,
  // so a cascade removes leaves before the packages they depend on. Visited
  // nodes make cycles safe, and the ID tie-break keeps ordering deterministic.
  let mut reverse: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
  for record in installed {
    for dependency in &record.manifest.dependencies {
      reverse
        .entry(dependency.id.as_str())
        .or_default()
        .insert(record.manifest.id.as_str());
    }
  }
  let mut remaining: BTreeSet<&str> = BTreeSet::new();
  let mut frontier = vec![target];
  while let Some(id) = frontier.pop() {
    for dependent in reverse.get(id).into_iter().flatten() {
      if *dependent != target && remaining.insert(dependent) {
        frontier.push(dependent);
      }
    }
  }
  let mut ordered = Vec::with_capacity(remaining.len());
  while !remaining.is_empty() {
    let next = remaining
      .iter()
      .find(|candidate| {
        // A candidate is a leaf when nothing else still to be removed depends
        // on it.
        !reverse
          .get(*candidate)
          .is_some_and(|dependents| dependents.iter().any(|other| remaining.contains(other)))
      })
      .copied();
    let Some(next) = next else {
      // A cycle among dependents: fall back to deterministic order so the
      // plan still deactivates and removes every member.
      let first = remaining.first().copied();
      if let Some(first) = first {
        remaining.remove(first);
        ordered.push(first);
      }
      continue;
    };
    remaining.remove(next);
    ordered.push(next);
  }
  ordered.into_iter().map(str::to_owned).collect()
}

/// Validate a version requirement against a version.
pub fn requirement_matches(requirement: &str, version: &Version) -> bool {
  VersionReq::parse(requirement).is_ok_and(|requirement| requirement.matches(version))
}

/// Build an ABI descriptor for a manifest, for hosts constructing descriptors.
pub fn descriptor_for(manifest: &Manifest) -> AbiDescriptor {
  manifest.abi.clone()
}

/// The payload digest recorded for an installed package.
pub fn installed_payload_digest(record: &InstalledPackage) -> String {
  digest_bytes(record.manifest.payload.digest.as_bytes())
}
