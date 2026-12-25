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
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use fibrae_abi::{AbiDescriptor, ArtifactId};
use fibrae_artifacts::{ArtifactDescriptor, ArtifactGeneration, ArtifactHost, ArtifactSource};
use fibrae_config::{ConfigBinding, ConfigEdit, ConfigError, ConfigPath, ConfigStore, Value};
use fibrae_distribution::{
  Candidate, Dependency, DistributionError, InstalledPackage, LocalPackage, Manifest,
  PackageSource, PackageStore, PolicyDecision, ResolutionError, Sources,
  TrustPolicy as PackageTrustPolicy, VerificationReportRecord, digest_bytes, read_local_package,
  resolve, verify_local_package,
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
      DistributionError::CurrentPackage(message) => Self::ReverseDependency(message),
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
}

/// One step in a plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
  /// Whether the current manifest carries a configuration schema.
  pub has_config_schema: bool,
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

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
  revision: u64,
  current: BTreeMap<String, String>,
  previous: BTreeMap<String, String>,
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
    } = config;
    fs::create_dir_all(&root).map_err(io_error)?;
    let store = PackageStore::open(root.join("packages"))?;
    let state = load_state(&root)?;
    let manager = Self {
      root,
      host,
      trust,
      sources,
      lifecycle,
      config: config_store,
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

  fn state(&self) -> State {
    self.inner.lock().expect("manager state lock").state.clone()
  }

  fn recover_journal(&self) -> Result<(), ManagerError> {
    let path = self.root.join("journal.json");
    let Ok(bytes) = fs::read(&path) else {
      return Ok(());
    };
    let journal: Journal = serde_json::from_slice(&bytes)
      .map_err(|error| ManagerError::CorruptState(format!("journal: {error}")))?;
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
        has_config_schema: false,
      });
      view.installed.push(record.manifest.version.to_string());
      if state.current.get(&id) == Some(&record.manifest.version.to_string()) {
        view.current = Some(record.manifest.version.to_string());
        view.source = Some(record.source.clone());
        view.verification = Some(record.report.clone());
        view.capabilities = record.manifest.capabilities.clone();
        view.entries = record.manifest.entries.clone();
        view.dependencies = record.manifest.dependencies.clone();
        view.has_config_schema = record.manifest.config.is_some();
      }
      if state.previous.get(&id) == Some(&record.manifest.version.to_string()) {
        view.previous = Some(record.manifest.version.to_string());
      }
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

  /// List installed packages.
  pub fn installed(&self) -> Result<Vec<InstalledPackage>, ManagerError> {
    Ok(self.store.installed()?)
  }

  /// Build a side-effect-free plan.
  pub fn plan(&self, request: Request) -> Result<Plan, ManagerError> {
    let state = self.state();
    let installed = self.store.installed()?;
    let candidates = self.sources.scan()?;
    let mut packages: Vec<PlannedPackage> = Vec::new();
    let mut steps: Vec<Step> = Vec::new();
    let mut confirmations = BTreeSet::new();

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
        let (manifest, directory) = select_candidate(&candidates, id, version.as_deref())?;
        let resolved = resolve(
          &[Dependency {
            id: id.clone(),
            requirement: format!("={}", manifest.version),
          }],
          &candidate_manifests(&candidates, &installed),
        )?;
        for manifest in resolved {
          add_install_package(
            &self.trust,
            &candidates,
            &manifest,
            &mut packages,
            &mut steps,
          )?;
        }
        let _ = directory;
      }
      Request::Update { id } => {
        let current_version = match state.current.get(id) {
          Some(version) => version
            .parse::<Version>()
            .map_err(|error| ManagerError::InvalidRequest(error.to_string()))?,
          None => installed_manifest(id, None)?.manifest.version,
        };
        let candidates_for: Vec<&Candidate> = candidates
          .iter()
          .filter(|candidate| {
            candidate.manifest.id == *id && candidate.manifest.version > current_version
          })
          .collect();
        let Some(candidate) = candidates_for
          .iter()
          .max_by(|left, right| left.manifest.version.cmp(&right.manifest.version))
        else {
          return Err(ManagerError::InvalidRequest(format!(
            "no update is available for `{id}`"
          )));
        };
        let resolved = resolve(
          &[Dependency {
            id: id.clone(),
            requirement: format!("={}", candidate.manifest.version),
          }],
          &candidate_manifests(&candidates, &installed),
        )?;
        for manifest in &resolved {
          add_install_package(
            &self.trust,
            &candidates,
            manifest,
            &mut packages,
            &mut steps,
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
        let resolved = resolve(
          &[Dependency {
            id: id.clone(),
            requirement: format!("={}", record.manifest.version),
          }],
          &installed_manifests(&installed),
        )?;
        for manifest in resolved {
          let record = installed_manifest(&manifest.id, Some(&manifest.version.to_string()))?;
          packages.push(planned_from_installed(&record));
          steps.push(Step::Activate {
            id: record.manifest.id.clone(),
            version: record.manifest.version.to_string(),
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
        let resolved = resolve(
          &[Dependency {
            id: id.clone(),
            requirement: format!("={}", record.manifest.version),
          }],
          &installed_manifests(&installed),
        )?;
        for manifest in resolved {
          let record = installed_manifest(&manifest.id, Some(&manifest.version.to_string()))?;
          packages.push(planned_from_installed(&record));
          steps.push(Step::Activate {
            id: record.manifest.id.clone(),
            version: record.manifest.version.to_string(),
          });
          confirmations.insert(Confirmation::NativeLoad);
        }
      }
      Request::Uninstall { id, cascade } => {
        let target = installed_manifest(id, None)?;
        let dependents = reverse_dependents(&installed, id);
        if !dependents.is_empty() && !cascade {
          return Err(ManagerError::ReverseDependency(format!(
            "installed packages depend on `{id}`: {}",
            dependents.join(", ")
          )));
        }
        for dependent in &dependents {
          if self.active_contains(dependent) {
            steps.push(Step::Deactivate {
              id: dependent.clone(),
            });
          }
        }
        if self.active_contains(id) {
          steps.push(Step::Deactivate { id: id.clone() });
        }
        for dependent in &dependents {
          let record = installed_manifest(dependent, None)?;
          steps.push(Step::Remove {
            id: dependent.clone(),
            version: record.manifest.version.to_string(),
          });
          confirmations.insert(Confirmation::RemovePackage);
        }
        steps.push(Step::Remove {
          id: target.manifest.id.clone(),
          version: target.manifest.version.to_string(),
        });
        confirmations.insert(Confirmation::RemovePackage);
      }
    }

    let plan_id = {
      let mut next = self.next_plan.lock().expect("plan counter");
      *next += 1;
      format!("{}-{next}", state.revision)
    };
    Ok(Plan {
      id: plan_id,
      revision: state.revision,
      request,
      steps,
      packages,
      confirmations: confirmations.into_iter().collect(),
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
    let previous_state = self.state();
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
      Ok(mut history) => {
        let mut state = self.inner.lock().expect("manager state lock").state.clone();
        state.revision = previous_state.revision + 1;
        state.history.append(&mut history);
        write_state(&self.root, &state)?;
        self.inner.lock().expect("manager state lock").state = state.clone();
        let _ = fs::remove_file(self.root.join("journal.json"));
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
    let journal = Journal {
      previous: previous.clone(),
      request: request.clone(),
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
        Step::Remove { id, version } => {
          let artifact_id = ArtifactId::new(id.clone()).map_err(abi_error)?;
          let parsed = version
            .parse::<Version>()
            .map_err(|error| ManagerError::InvalidRequest(error.to_string()))?;
          self.store.remove(&artifact_id, &parsed)?;
          {
            let mut inner = self.inner.lock().expect("manager state lock");
            if inner.state.current.get(id) == Some(version) {
              inner.state.current.remove(id);
            }
            if inner.state.previous.get(id) == Some(version) {
              inner.state.previous.remove(id);
            }
          }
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
    let leases = self.host.leases(&artifact_id, generation).unwrap_or(0);
    if leases == 0 {
      let _ = plugin.deactivate();
      let _ = self.host.retire(&artifact_id, generation);
      self.restore_previous_generation(id);
      drop(prepare_lease);
      return Err(ManagerError::Lifecycle(
        "lifecycle adapter did not hold an artifact lease".into(),
      ));
    }
    drop(prepare_lease);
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
    inner
      .state
      .previous
      .insert(id.to_owned(), previous_current.unwrap_or_default());
    drop(inner);
    if let Some(previous) = previous_active {
      let _ = previous.plugin.deactivate();
      let previous_id = ArtifactId::new(id.to_owned()).map_err(abi_error)?;
      let _ = self.host.retire(&previous_id, previous.generation);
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
    let record = self.current_record(id)?;
    let store = self
      .config
      .as_ref()
      .ok_or_else(|| ManagerError::InvalidRequest("no configuration store is configured".into()))?;
    let binding = ConfigBinding::new(id);
    let mut document = store.open(&binding)?;
    document.apply(edits)?;
    let value = document.read(&ConfigPath::empty())?;
    if let Some(schema) = &record.manifest.config {
      let diagnostics = schema.validate(&value);
      if !diagnostics.is_empty() {
        return Err(ManagerError::Config(format!(
          "configuration failed validation: {}",
          diagnostics
            .iter()
            .map(|diagnostic| format!("{}: {}", diagnostic.path, diagnostic.message))
            .collect::<Vec<_>>()
            .join("; ")
        )));
      }
    }
    store.save(&binding, document.as_ref())?;
    let redacted = record
      .manifest
      .config
      .as_ref()
      .map_or_else(|| value.clone(), |schema| schema.redact(&value));
    Ok(redacted)
  }

  /// Durable operation history.
  pub fn history(&self) -> Vec<HistoryEntry> {
    self.state().history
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
  path: PathBuf,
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
      Ok(()) => Ok(Self { path }),
      Err(std::fs::TryLockError::WouldBlock) => Err(ManagerError::Busy),
      Err(std::fs::TryLockError::Error(error)) => Err(io_error(error)),
    }
  }
}

impl Drop for StateLock {
  fn drop(&mut self) {
    let _ = File::open(&self.path).and_then(|file| file.unlock());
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
    Ok(bytes) => serde_json::from_slice(&bytes)
      .map_err(|error| ManagerError::CorruptState(format!("{}: {error}", path.display()))),
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
    Err(error) => Err(io_error(error)),
  }
}

fn write_state(root: &Path, state: &State) -> Result<(), ManagerError> {
  let path = root.join("state.json");
  let temporary = root.join("state.json.tmp");
  fs::write(
    &temporary,
    serde_json::to_vec_pretty(state).map_err(|error| ManagerError::Io(error.to_string()))?,
  )
  .map_err(io_error)?;
  File::open(&temporary)
    .and_then(|file| file.sync_all())
    .map_err(io_error)?;
  fs::rename(&temporary, &path).map_err(io_error)
}

fn request_code(request: &Request) -> &'static str {
  match request {
    Request::Install { .. } => "install",
    Request::Update { .. } => "update",
    Request::Activate { .. } => "activate",
    Request::Deactivate { .. } => "deactivate",
    Request::Rollback { .. } => "rollback",
    Request::Uninstall { .. } => "uninstall",
  }
}

fn request_id(request: &Request) -> &str {
  match request {
    Request::Install { id, .. }
    | Request::Update { id }
    | Request::Activate { id, .. }
    | Request::Deactivate { id }
    | Request::Rollback { id }
    | Request::Uninstall { id, .. } => id,
  }
}

fn candidate_manifests(candidates: &[Candidate], installed: &[InstalledPackage]) -> Vec<Manifest> {
  // Installed packages and source candidates can describe the same version.
  // Resolution sees one manifest per id/version; an installed copy wins so a
  // reinstall of identical content stays idempotent.
  let mut manifests: BTreeMap<(String, Version), Manifest> = BTreeMap::new();
  for candidate in candidates {
    manifests.insert(
      (
        candidate.manifest.id.clone(),
        candidate.manifest.version.clone(),
      ),
      candidate.manifest.clone(),
    );
  }
  for record in installed {
    manifests.insert(
      (record.manifest.id.clone(), record.manifest.version.clone()),
      record.manifest.clone(),
    );
  }
  manifests.into_values().collect()
}

fn installed_manifests(installed: &[InstalledPackage]) -> Vec<Manifest> {
  installed
    .iter()
    .map(|record| record.manifest.clone())
    .collect()
}

fn select_candidate(
  candidates: &[Candidate],
  id: &str,
  version: Option<&str>,
) -> Result<(Manifest, Option<PathBuf>), ManagerError> {
  let matching: Vec<&Candidate> = candidates
    .iter()
    .filter(|candidate| {
      candidate.manifest.id == id
        && version.is_none_or(|version| candidate.manifest.version.to_string() == version)
    })
    .collect();
  let Some(candidate) = matching
    .iter()
    .max_by(|left, right| left.manifest.version.cmp(&right.manifest.version))
  else {
    return Err(ManagerError::InvalidRequest(format!(
      "no candidate for `{id}`{}",
      version.map_or_else(String::new, |version| format!(" {version}"))
    )));
  };
  Ok((candidate.manifest.clone(), candidate.directory.clone()))
}

fn add_install_package(
  trust: &PackageTrustPolicy,
  candidates: &[Candidate],
  manifest: &Manifest,
  packages: &mut Vec<PlannedPackage>,
  steps: &mut Vec<Step>,
) -> Result<(), ManagerError> {
  let Some(candidate) = candidates.iter().find(|candidate| {
    candidate.manifest.id == manifest.id && candidate.manifest.version == manifest.version
  }) else {
    // Already installed and no source candidate: nothing to install.
    return Ok(());
  };
  let directory = candidate
    .directory
    .clone()
    .ok_or_else(|| ManagerError::InvalidRequest("candidate has no local directory".into()))?;
  let local = read_local_package(&directory)?;
  let report = verify_local_package(&local, trust)?;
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

fn reverse_dependents(installed: &[InstalledPackage], target: &str) -> Vec<String> {
  let mut dependents: BTreeSet<String> = BTreeSet::new();
  for record in installed {
    if record.manifest.id == target {
      continue;
    }
    if record
      .manifest
      .dependencies
      .iter()
      .any(|dependency| dependency.id == target)
    {
      dependents.insert(record.manifest.id.clone());
    }
  }
  dependents.into_iter().collect()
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
