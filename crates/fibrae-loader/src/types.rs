//! Public loader types: providers, candidates, status, observations, outcomes,
//! views, diagnostics, and configuration inputs.

use std::path::PathBuf;
use std::sync::Arc;

use fibrae::RuntimeHandle;
use fibrae_abi::{ArtifactId, GenericValue};
use fibrae_artifacts::{ArtifactHost, ArtifactSource};
use fibrae_config::{NodeKind, PluginDependency, PluginId, PluginSchema, Severity, UpdateMode};
use fibrae_distribution::Manifest;
use semver::Version;
use serde::{Deserialize, Serialize};

/// Where a provider implementation comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderSource {
  /// Embedded in-process provider compiled into the host binary.
  Builtin,
  /// Provider supplied by a dynamically loaded artifact.
  Dynamic,
}

/// Stable identity of one provider implementation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProviderId {
  /// Whether the provider is built in or dynamic.
  pub source: ProviderSource,
  /// Artifact that supplies the provider.
  #[serde(with = "crate::serde_helpers::artifact_id")]
  pub artifact: ArtifactId,
  /// Plugin ID the provider implements.
  pub plugin_id: PluginId,
}

impl ProviderId {
  /// A built-in provider identity.
  pub fn builtin(artifact: ArtifactId, plugin_id: PluginId) -> Self {
    Self {
      source: ProviderSource::Builtin,
      artifact,
      plugin_id,
    }
  }

  /// A dynamic provider identity.
  pub fn dynamic(artifact: ArtifactId, plugin_id: PluginId) -> Self {
    Self {
      source: ProviderSource::Dynamic,
      artifact,
      plugin_id,
    }
  }
}

/// One candidate provider for a plugin ID.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProviderCandidate {
  /// Provider identity.
  pub id: ProviderId,
  /// Artifact version that supplies the provider.
  pub artifact_version: Version,
  /// Node kind the provider declares.
  pub node_kind: NodeKind,
  /// Configuration schema owned by the plugin author.
  pub schema: PluginSchema,
  /// Required plugin dependencies.
  pub dependencies: Vec<PluginDependency>,
  /// Conflicting plugin IDs.
  pub conflicts: Vec<PluginId>,
  /// How configuration changes are applied.
  pub update_mode: UpdateMode,
}

/// Why a plugin is not loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotLoadedReason {
  /// No provider candidate exists for the plugin ID.
  Missing,
  /// The plugin is disabled by manager state.
  Disabled,
  /// A required plugin dependency has no effective provider or does not meet
  /// its version requirement.
  DependencyMissing,
  /// Several candidates exist with no effective provider, or a conflicting
  /// plugin is loaded.
  Conflict,
  /// The artifact ABI does not match this host.
  AbiMismatch,
  /// The artifact trust policy denied the artifact.
  TrustDenied,
  /// The artifact, provider entry, or provider load failed.
  LoadFailed,
  /// The provider reported that this process cannot replace the code.
  RestartRequired,
  /// Old code could not be released and remains mapped.
  RecoveryRequired,
}

/// Loader-visible status of a plugin ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PluginStatus {
  /// The provider is loaded.
  Loaded,
  /// The plugin is not loaded, with a reason.
  NotLoaded {
    /// Why the plugin is not loaded.
    reason: NotLoadedReason,
  },
}

impl PluginStatus {
  /// Whether the provider is loaded.
  pub fn is_loaded(&self) -> bool {
    matches!(self, Self::Loaded)
  }

  /// The not-loaded reason, if any.
  pub fn reason(&self) -> Option<NotLoadedReason> {
    match self {
      Self::Loaded => None,
      Self::NotLoaded { reason } => Some(*reason),
    }
  }
}

/// One provider observation: opaque provider state plus readiness flags.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderObservation {
  /// Provider-defined opaque state string.
  pub state: String,
  /// Whether new code is ready to process work.
  pub new_ready: bool,
  /// Whether old code is ready to hand over work.
  pub old_ready: bool,
  /// Whether the reload or configuration operation failed.
  pub failed: bool,
  /// Whether the provider reports that a process restart is required.
  pub restart_required: bool,
  /// Whether old code could not be released and remains mapped.
  pub recovery_required: bool,
}

impl ProviderObservation {
  /// An idle observation with the given state.
  pub fn idle(state: impl Into<String>) -> Self {
    Self {
      state: state.into(),
      new_ready: false,
      old_ready: false,
      failed: false,
      restart_required: false,
      recovery_required: false,
    }
  }
}

/// Observable reload progress for one plugin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadStatus {
  /// Plugin ID being reloaded.
  pub plugin_id: PluginId,
  /// Provider-defined opaque state.
  pub state: String,
  /// Whether new code is ready to process work.
  pub new_ready: bool,
  /// Whether old code is ready to hand over work.
  pub old_ready: bool,
  /// Whether the reload failed.
  pub failed: bool,
  /// Whether both readiness flags have been observed.
  pub completed: bool,
}

/// What the loader did for a plugin during a reconcile or poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginAction {
  /// The provider was loaded for the first time or switched.
  Loaded,
  /// Configuration was applied in place.
  Configured,
  /// A reload handoff was started or completed.
  Reloaded,
  /// The provider was released.
  Unloaded,
  /// The plugin was disabled.
  Disabled,
  /// Nothing changed.
  Unchanged,
  /// The operation failed for this plugin.
  Failed,
}

/// Per-plugin result of a reconcile or poll.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginOutcome {
  /// Plugin ID.
  pub plugin_id: PluginId,
  /// Action taken.
  pub action: PluginAction,
  /// Resulting plugin status.
  pub status: PluginStatus,
  /// Reload progress, when a reload is in progress or completed.
  pub reload: Option<ReloadStatus>,
  /// Human-readable message, never containing secret values.
  pub message: Option<String>,
  /// Whether this plugin requires a process restart.
  pub restart_required: bool,
  /// Whether this plugin requires operator recovery.
  pub recovery_required: bool,
}

impl PluginOutcome {
  /// Build an outcome with no message and no flags.
  pub fn new(plugin_id: &PluginId, action: PluginAction, status: PluginStatus) -> Self {
    Self {
      plugin_id: plugin_id.clone(),
      action,
      status,
      reload: None,
      message: None,
      restart_required: false,
      recovery_required: false,
    }
  }
}

/// A diagnostic reported by the loader.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoaderDiagnostic {
  /// Stable machine-readable code.
  pub code: String,
  /// Plugin ID the diagnostic belongs to, when known.
  pub plugin_id: Option<PluginId>,
  /// Artifact ID the diagnostic belongs to, when known.
  #[serde(with = "crate::serde_helpers::artifact_id_option")]
  pub artifact: Option<ArtifactId>,
  /// Human-readable explanation; never contains secret values.
  pub message: String,
  /// Severity.
  pub severity: Severity,
}

/// Result of a reconcile or poll.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoaderReport {
  /// Per-plugin outcomes in deterministic order.
  pub outcomes: Vec<PluginOutcome>,
  /// Diagnostics produced by the operation.
  pub diagnostics: Vec<LoaderDiagnostic>,
  /// Whether any plugin requires a process restart.
  pub restart_required: bool,
  /// Whether any plugin requires operator recovery.
  pub recovery_required: bool,
}

impl LoaderReport {
  /// The outcome for one plugin, if present.
  pub fn outcome(&self, plugin_id: &PluginId) -> Option<&PluginOutcome> {
    self
      .outcomes
      .iter()
      .find(|outcome| &outcome.plugin_id == plugin_id)
  }
}

/// Result of unloading one artifact's code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnloadStatus {
  /// Artifact ID.
  #[serde(with = "crate::serde_helpers::artifact_id")]
  pub artifact: ArtifactId,
  /// Live code handles for the artifact across all versions.
  pub code_handles: usize,
  /// Whether releasing code for the artifact failed and left it mapped.
  pub release_failed: bool,
  /// Whether a reload for one of the artifact's plugins is still in progress.
  pub reloads_in_progress: bool,
  /// Per-plugin outcomes produced by the unload.
  pub outcomes: Vec<PluginOutcome>,
  /// Diagnostics produced by the unload.
  pub diagnostics: Vec<LoaderDiagnostic>,
}

impl UnloadStatus {
  /// Whether the artifact can be removed: no code handles remain, no release
  /// failed, and no reload is in progress.
  pub fn complete(&self) -> bool {
    self.code_handles == 0 && !self.release_failed && !self.reloads_in_progress
  }
}

/// A read-only view of one plugin for hosts and UIs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PluginView {
  /// Plugin ID.
  pub plugin_id: PluginId,
  /// Node kind of the effective provider or candidate.
  pub node_kind: Option<NodeKind>,
  /// Current status.
  pub status: PluginStatus,
  /// Effective provider, when one is selected.
  pub effective_provider: Option<ProviderId>,
  /// All provider candidates, in deterministic order.
  pub candidates: Vec<ProviderCandidate>,
  /// Schema of the effective provider, when one is selected.
  pub schema: Option<PluginSchema>,
  /// Configuration update mode of the effective provider, when one is selected.
  pub update_mode: Option<UpdateMode>,
  /// Whether the plugin is enabled.
  pub enabled: bool,
  /// Reload progress, when a reload is in progress or was last completed.
  pub reload: Option<ReloadStatus>,
  /// Whether the plugin requires operator recovery.
  pub recovery_required: bool,
}

/// A read-only view of one loader artifact registration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoaderArtifactView {
  /// Artifact ID.
  #[serde(with = "crate::serde_helpers::artifact_id")]
  pub id: ArtifactId,
  /// Artifact version.
  pub version: Version,
  /// Whether the artifact is built in or dynamic.
  pub source: ProviderSource,
  /// Plugin IDs provided by the artifact, in declaration order.
  pub plugins: Vec<PluginId>,
  /// Live code handles held for this artifact across all versions.
  pub code_handles: usize,
  /// Whether the loader currently holds a loaded provider from the artifact.
  pub loaded: bool,
  /// Whether releasing code for the artifact failed and left it mapped.
  pub release_failed: bool,
}

/// One plugin's effective configuration input for the loader.
#[derive(Clone, Debug, PartialEq)]
pub enum PluginConfigInput {
  /// Valid effective configuration, already converted to a generic value.
  Value(GenericValue),
  /// The plugin's configuration is invalid; the plugin must not load.
  Invalid,
}

/// Effective configuration inputs keyed by plugin ID.
pub type EffectiveConfigurations = std::collections::BTreeMap<PluginId, PluginConfigInput>;

/// Host information passed to a provider when it loads.
#[derive(Clone)]
pub struct ProviderHost {
  /// Artifact that supplies the provider.
  pub artifact: ArtifactId,
  /// Plugin ID being loaded.
  pub plugin_id: PluginId,
  /// Optional kernel runtime handle.
  pub kernel: Option<RuntimeHandle>,
  /// Optional code handle for dynamic providers.
  pub code: Option<fibrae_artifacts::CodeHandle>,
}

impl std::fmt::Debug for ProviderHost {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter
      .debug_struct("ProviderHost")
      .field("artifact", &self.artifact)
      .field("plugin_id", &self.plugin_id)
      .field("has_kernel", &self.kernel.is_some())
      .field("has_code", &self.code.is_some())
      .finish()
  }
}

/// Error returned by a provider operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderError {
  /// Human-readable message; never contains secret values.
  pub message: String,
  /// Whether the provider entry ABI does not match this host.
  pub abi_mismatch: bool,
  /// Whether the provider requires a process restart.
  pub restart_required: bool,
  /// Whether old code could not be released and remains mapped.
  pub recovery_required: bool,
}

impl ProviderError {
  /// A plain failure.
  pub fn new(message: impl Into<String>) -> Self {
    Self {
      message: message.into(),
      abi_mismatch: false,
      restart_required: false,
      recovery_required: false,
    }
  }

  /// A failure caused by an incompatible provider entry ABI.
  pub fn abi_mismatch(message: impl Into<String>) -> Self {
    Self {
      message: message.into(),
      abi_mismatch: true,
      restart_required: false,
      recovery_required: false,
    }
  }

  /// A failure that requires a process restart.
  pub fn restart_required(message: impl Into<String>) -> Self {
    Self {
      message: message.into(),
      abi_mismatch: false,
      restart_required: true,
      recovery_required: false,
    }
  }

  /// A failure that leaves old code mapped and requires recovery.
  pub fn recovery_required(message: impl Into<String>) -> Self {
    Self {
      message: message.into(),
      abi_mismatch: false,
      restart_required: false,
      recovery_required: true,
    }
  }
}

impl std::fmt::Display for ProviderError {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter.write_str(&self.message)
  }
}

impl std::error::Error for ProviderError {}

/// An in-process provider implementation.
///
/// Built-in providers and dynamic providers adapted from the provider entry
/// ABI implement the same lifecycle: load with a generic configuration value,
/// configure in place, reload through a provider-owned handoff boundary, and
/// release.
pub trait Provider: Send + Sync {
  /// Create a provider instance from configuration.
  fn load(
    &self,
    config: GenericValue,
    host: &ProviderHost,
  ) -> Result<Box<dyn ProviderInstance>, ProviderError>;
}

/// One loaded provider instance owned by the loader.
pub trait ProviderInstance: Send {
  /// Apply configuration in place. On failure the old configuration stays
  /// active.
  fn configure(&mut self, config: GenericValue) -> Result<(), ProviderError>;

  /// Begin a provider-defined reload handoff with new configuration.
  fn reload(&mut self, config: GenericValue) -> Result<(), ProviderError>;

  /// Report provider-defined reload state and readiness.
  fn observe(&mut self) -> ProviderObservation;

  /// Release the provider instance and its runtime instances.
  ///
  /// On failure the instance remains usable for a later retry and the old
  /// code remains mapped.
  fn release(&mut self) -> Result<(), ProviderError>;
}

/// A built-in plugin descriptor and provider.
#[derive(Clone)]
pub struct BuiltinPlugin {
  /// Plugin ID.
  pub id: PluginId,
  /// Node kind.
  pub node_kind: NodeKind,
  /// Configuration schema.
  pub schema: PluginSchema,
  /// Required plugin dependencies.
  pub dependencies: Vec<PluginDependency>,
  /// Conflicting plugin IDs.
  pub conflicts: Vec<PluginId>,
  /// Configuration update mode.
  pub update_mode: UpdateMode,
  /// In-process provider implementation.
  pub provider: Arc<dyn Provider>,
}

impl std::fmt::Debug for BuiltinPlugin {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter
      .debug_struct("BuiltinPlugin")
      .field("id", &self.id)
      .field("node_kind", &self.node_kind)
      .field("update_mode", &self.update_mode)
      .finish_non_exhaustive()
  }
}

/// A built-in artifact: embedded provider sources compiled into the binary.
#[derive(Clone, Debug)]
pub struct BuiltinArtifact {
  /// Artifact ID.
  pub id: ArtifactId,
  /// Artifact version.
  pub version: Version,
  /// Plugins provided by this artifact.
  pub plugins: Vec<BuiltinPlugin>,
}

/// A dynamic artifact registration supplied by the manager.
#[derive(Clone, Debug)]
pub struct DynamicArtifactRegistration {
  /// Parsed manifest.
  pub manifest: Manifest,
  /// Filesystem path of the artifact payload.
  pub payload_path: PathBuf,
  /// Provenance for trust checks.
  pub source: ArtifactSource,
}

/// Configuration for a new loader.
#[derive(Clone)]
pub struct LoaderConfig {
  /// Shared artifact host.
  pub host: Arc<ArtifactHost>,
  /// Optional kernel runtime handle.
  pub kernel: Option<RuntimeHandle>,
  /// Built-in artifacts.
  pub builtins: Vec<BuiltinArtifact>,
}

impl std::fmt::Debug for LoaderConfig {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter
      .debug_struct("LoaderConfig")
      .field("builtins", &self.builtins.len())
      .field("has_kernel", &self.kernel.is_some())
      .finish_non_exhaustive()
  }
}
