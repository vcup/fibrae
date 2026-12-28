//! Public manager data types: requests, previews, operation results, views,
//! events, and durable history.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use fibrae_config::{DeclarationChain, Diagnostic, EffectiveConfiguration, Hash, PluginId};
use fibrae_distribution::{Dependency, PackageSource};
use fibrae_loader::{LoaderArtifactView, PluginAction, PluginOutcome, PluginStatus, ProviderId};
use semver::Version;
use serde::{Deserialize, Serialize};

pub use fibrae_config::NodeKind;

/// Maximum number of history entries retained in memory and on disk.
pub const HISTORY_LIMIT: usize = 1000;

/// A host request to the manager.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum Request {
  /// Install a package and its dependencies, selecting them for loading.
  Install {
    /// Artifact ID.
    id: String,
    /// Optional exact version.
    #[serde(default)]
    version: Option<String>,
  },
  /// Install the highest available version newer than the selected one and
  /// select it.
  Update {
    /// Artifact ID.
    id: String,
  },
  /// Select the previously selected version again.
  Rollback {
    /// Artifact ID.
    id: String,
  },
  /// Remove an installed package, optionally with reverse dependents.
  Uninstall {
    /// Artifact ID.
    id: String,
    /// Also remove transitive reverse dependents, leaves first.
    #[serde(default)]
    cascade: bool,
  },
  /// Select one provider candidate for a plugin ID.
  SelectProvider {
    /// Plugin ID.
    plugin_id: PluginId,
    /// Provider candidate to select.
    provider: ProviderId,
  },
  /// Enable a plugin so its effective provider loads.
  EnablePlugin {
    /// Plugin ID.
    plugin_id: PluginId,
  },
  /// Disable a plugin and release its provider.
  DisablePlugin {
    /// Plugin ID.
    plugin_id: PluginId,
  },
}

impl Request {
  /// Stable operation code used in history, events, and results.
  pub fn operation(&self) -> &'static str {
    match self {
      Self::Install { .. } => "install",
      Self::Update { .. } => "update",
      Self::Rollback { .. } => "rollback",
      Self::Uninstall { .. } => "uninstall",
      Self::SelectProvider { .. } => "select_provider",
      Self::EnablePlugin { .. } => "enable_plugin",
      Self::DisablePlugin { .. } => "disable_plugin",
    }
  }

  /// The target recorded in the recovery journal and history.
  pub fn target(&self) -> String {
    match self {
      Self::Install { id, .. }
      | Self::Update { id }
      | Self::Rollback { id }
      | Self::Uninstall { id, .. } => id.clone(),
      Self::SelectProvider { plugin_id, .. }
      | Self::EnablePlugin { plugin_id }
      | Self::DisablePlugin { plugin_id } => plugin_id.as_str().to_owned(),
    }
  }
}

/// A transient fingerprint of the durable state a preview was computed from.
///
/// It is not persisted and is not an operation identity. Pass it to
/// [`crate::Manager::execute`] to reject an operation when state changed
/// since the preview.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Fingerprint(String);

impl Fingerprint {
  /// Build a fingerprint from its hex text.
  pub fn new(value: impl Into<String>) -> Self {
    Self(value.into())
  }

  /// The hex text.
  pub fn as_str(&self) -> &str {
    &self.0
  }
}

impl fmt::Display for Fingerprint {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str(&self.0)
  }
}

/// What an operation did to an artifact selection, a package, or a previewed
/// item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeAction {
  /// A package was installed into the store.
  Installed,
  /// An artifact was updated to a newer version.
  Updated,
  /// An artifact was rolled back to its previous version.
  RolledBack,
  /// An artifact or package was removed.
  Removed,
  /// An artifact or provider was selected.
  Selected,
  /// Nothing changed.
  Kept,
}

/// One artifact-level change or preview item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactChange {
  /// Artifact ID.
  pub id: String,
  /// Artifact version.
  pub version: String,
  /// Action taken or previewed.
  pub action: ChangeAction,
}

/// One package-level change or preview item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageChange {
  /// Artifact ID.
  pub id: String,
  /// Artifact version.
  pub version: String,
  /// Action taken or previewed.
  pub action: ChangeAction,
}

/// One plugin-level change derived from a plugin outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginChange {
  /// Plugin ID.
  pub plugin_id: PluginId,
  /// Action taken by the loader.
  pub action: PluginAction,
  /// Resulting plugin status.
  pub status: PluginStatus,
  /// Effective provider after the operation, when one is selected.
  pub effective_provider: Option<ProviderId>,
  /// Whether the plugin is enabled.
  pub enabled: bool,
}

/// Preview of one artifact involved in a request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ArtifactPreview {
  /// Artifact ID.
  pub id: String,
  /// Artifact version.
  pub version: String,
  /// Source the artifact would come from, or came from when installed.
  pub source: PackageSource,
  /// Plugin IDs supplied by the artifact.
  pub plugins: Vec<PluginId>,
  /// Artifact-level dependencies.
  pub dependencies: Vec<Dependency>,
  /// Conflicting artifact IDs.
  pub conflicts: Vec<String>,
  /// Whether this version is installed.
  pub installed: bool,
  /// Whether this version is selected.
  pub selected: bool,
  /// Whether this version is the previous selection.
  pub previous: bool,
  /// Whether the package passed verification and policy.
  pub allowed: bool,
  /// Whether the declared ABI matches this host.
  pub abi_ok: bool,
  /// Action this request would take for the artifact.
  pub action: ChangeAction,
}

/// Preview of one package involved in a request, including verification data.
/// It never contains secret values.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PackagePreview {
  /// Artifact ID.
  pub id: String,
  /// Artifact version.
  pub version: String,
  /// Source the package would come from, or came from when installed.
  pub source: PackageSource,
  /// Signature status: trusted, untrusted, unsigned, or invalid.
  pub signature: String,
  /// Trusted signer label, when known.
  pub signer: Option<String>,
  /// Signature key identity, when known.
  pub key_id: Option<String>,
  /// Manifest digest.
  pub manifest_digest: String,
  /// Payload digest.
  pub payload_digest: String,
  /// Whether the payload digest matched the manifest.
  pub digest_ok: bool,
  /// Whether the payload size matched the manifest.
  pub size_ok: bool,
  /// Whether the declared ABI matches this host.
  pub abi_ok: bool,
  /// Whether verification and policy allowed the package.
  pub allowed: bool,
  /// Human-readable denial reasons.
  pub reasons: Vec<String>,
  /// Whether the package is already installed.
  pub installed: bool,
  /// Action this request would take for the package.
  pub action: ChangeAction,
}

/// Preview of one provider candidate for an affected plugin.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProviderPreview {
  /// Plugin ID.
  pub plugin_id: PluginId,
  /// Provider identity.
  pub provider: ProviderId,
  /// Artifact version supplying the provider.
  pub artifact_version: Version,
  /// Node kind declared by the provider.
  pub node_kind: NodeKind,
  /// Whether this provider would be effective.
  pub effective: bool,
  /// Whether this provider is the persisted choice.
  pub chosen: bool,
  /// Whether the plugin is enabled.
  pub enabled: bool,
}

/// Configuration impact of a request or of the applied configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigurationImpact {
  /// Configuration diagnostics; no values or secrets.
  pub diagnostics: Vec<Diagnostic>,
  /// Total declarations across declaration chains.
  pub declarations: usize,
  /// Plugin IDs named by configuration nodes but not provided by any artifact.
  pub missing_plugins: Vec<PluginId>,
  /// Plugin IDs affected by the request.
  pub affected_plugins: Vec<PluginId>,
  /// Source-set hash of the applied configuration.
  pub source_set_hash: Hash,
  /// Semantic hash of the applied configuration.
  pub semantic_hash: Hash,
}

/// A read-only summary of what a request would do. It never contains secret
/// values or complete configuration values.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PreviewSummary {
  /// Durable state revision the preview was computed from.
  pub revision: u64,
  /// Transient fingerprint of the durable state.
  pub fingerprint: Fingerprint,
  /// Artifacts involved in the request.
  pub artifacts: Vec<ArtifactPreview>,
  /// Packages involved in the request with verification data.
  pub packages: Vec<PackagePreview>,
  /// Provider candidates for affected plugins.
  pub providers: Vec<ProviderPreview>,
  /// Impact of the applied configuration.
  pub configuration: ConfigurationImpact,
  /// Non-fatal notes, such as an already selected package.
  pub warnings: Vec<String>,
}

/// Whether an operation is still running or has completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
  /// Provider reloads or code-handle waits are still in progress.
  InProgress,
  /// The operation committed its durable state.
  Completed,
}

/// Final outcome of an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationOutcome {
  /// The operation applied cleanly.
  Applied,
  /// The operation failed; inspect diagnostics and plugin outcomes.
  Failed,
}

/// The result of one operation. It never contains secret values or complete
/// configuration values.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OperationResult {
  /// Operation code.
  pub operation: String,
  /// Durable state revision after the operation.
  pub revision: u64,
  /// Overall outcome.
  pub outcome: OperationOutcome,
  /// Artifact selection changes.
  pub artifact_changes: Vec<ArtifactChange>,
  /// Package store changes.
  pub package_changes: Vec<PackageChange>,
  /// Plugin-level changes.
  pub plugin_changes: Vec<PluginChange>,
  /// Per-plugin loader outcomes.
  pub plugin_outcomes: Vec<PluginOutcome>,
  /// Non-fatal notes.
  pub warnings: Vec<String>,
  /// Configuration and loader diagnostics.
  pub diagnostics: Vec<Diagnostic>,
  /// History entries appended by this operation.
  pub history: Vec<HistoryEntry>,
  /// Whether any plugin requires a process restart.
  pub restart_required: bool,
  /// Whether any plugin requires operator recovery.
  pub recovery_required: bool,
}

/// One durable history entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
  /// Operation code.
  pub operation: String,
  /// Affected artifact or plugin ID.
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

/// A change event for a display layer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
  /// Stable event code.
  pub code: String,
  /// Affected artifact or plugin ID.
  pub id: String,
  /// Affected version, when relevant.
  pub version: Option<String>,
  /// Human-readable detail; never contains secret values.
  pub message: String,
}

/// A sink for change events emitted by committed operations.
pub trait EventSink: Send + Sync {
  /// Receive one event. A panicking sink is ignored and does not poison
  /// manager state.
  fn emit(&self, event: &Event);
}

/// One installed package as reported by the manager.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PackageView {
  /// Artifact ID.
  pub id: String,
  /// Artifact version.
  pub version: String,
  /// Whether this version is selected.
  pub selected: bool,
  /// Whether this version is the previous selection.
  pub previous: bool,
  /// Source recorded at install.
  pub source: PackageSource,
  /// Signature status recorded at install.
  pub signature: String,
  /// Trusted signer label, when known.
  pub signer: Option<String>,
  /// Signature key identity, when known.
  pub key_id: Option<String>,
  /// Manifest digest.
  pub manifest_digest: String,
  /// Payload digest.
  pub payload_digest: String,
  /// Whether verification and policy allowed the package at install.
  pub allowed: bool,
  /// Installed payload path.
  pub payload_path: PathBuf,
  /// Plugin IDs supplied by the artifact.
  pub plugins: Vec<PluginId>,
  /// Artifact-level dependencies.
  pub dependencies: Vec<Dependency>,
  /// Conflicting artifact IDs.
  pub conflicts: Vec<String>,
}

/// The applied configuration view. Effective values are masked.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConfigurationView {
  /// Configured root files.
  pub roots: Vec<PathBuf>,
  /// Files that contributed to the composition.
  pub files: Vec<PathBuf>,
  /// Source-set hash.
  pub source_set_hash: Hash,
  /// Semantic hash.
  pub semantic_hash: Hash,
  /// Declaration chains.
  pub declaration_chains: Vec<DeclarationChain>,
  /// Configuration diagnostics.
  pub diagnostics: Vec<Diagnostic>,
  /// Missing plugin IDs.
  pub missing_plugins: Vec<PluginId>,
  /// Masked effective configuration for every plugin that resolves.
  pub effective: BTreeMap<PluginId, EffectiveConfiguration>,
  /// Semantic hash of the applied configuration, when a format is configured.
  pub applied_hash: Option<Hash>,
  /// Semantic hash of the configuration on disk.
  pub saved_hash: Option<Hash>,
  /// Whether the applied configuration differs from disk or a save failed.
  pub unsaved: bool,
}

/// Applied and saved configuration hashes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigurationStatus {
  /// Semantic hash of the applied configuration.
  pub applied_hash: Option<Hash>,
  /// Semantic hash of the configuration on disk.
  pub saved_hash: Option<Hash>,
  /// Whether the applied configuration is unsaved.
  pub unsaved: bool,
}

/// A read-only view of one loader artifact registration.
pub type ArtifactView = LoaderArtifactView;
