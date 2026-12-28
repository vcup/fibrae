//! Loader state, provider resolution, reconciliation, reload polling, and
//! code-handle lifetime.

#![expect(
  clippy::expect_used,
  reason = "loader invariants hold plugin state for every plugin it resolves; a missing entry is unrecoverable"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use fibrae_abi::{ArtifactId, GenericValue};
use fibrae_artifacts::{ArtifactDescriptor, ArtifactError, ArtifactHost, CodeHandle};
use fibrae_config::{PluginId, PluginRegistration, PluginRegistry, Severity, UpdateMode};
use semver::{Version, VersionReq};

use crate::abi_adapter::AbiProvider;
use crate::types::{
  BuiltinArtifact, DynamicArtifactRegistration, EffectiveConfigurations, LoaderArtifactView,
  LoaderConfig, LoaderDiagnostic, LoaderReport, NotLoadedReason, PluginAction, PluginConfigInput,
  PluginOutcome, PluginStatus, PluginView, Provider, ProviderCandidate, ProviderError,
  ProviderHost, ProviderId, ProviderInstance, ProviderObservation, ProviderSource, ReloadStatus,
  UnloadStatus,
};

/// Stable diagnostic codes reported by the loader.
pub mod codes {
  /// No provider candidate exists for a plugin ID.
  pub const MISSING: &str = "missing";
  /// The plugin is disabled.
  pub const DISABLED: &str = "disabled";
  /// A required plugin dependency is unsatisfied.
  pub const DEPENDENCY_MISSING: &str = "dependency_missing";
  /// Several candidates exist with no effective provider, or a conflict is loaded.
  pub const CONFLICT: &str = "conflict";
  /// The artifact ABI does not match this host.
  pub const ABI_MISMATCH: &str = "abi_mismatch";
  /// The trust policy denied the artifact.
  pub const TRUST_DENIED: &str = "trust_denied";
  /// Loading the artifact or provider failed.
  pub const LOAD_FAILED: &str = "load_failed";
  /// The provider requires a process restart.
  pub const RESTART_REQUIRED: &str = "restart_required";
  /// Old code could not be released and remains mapped.
  pub const RECOVERY_REQUIRED: &str = "recovery_required";
  /// A provider operation failed.
  pub const PROVIDER_FAILED: &str = "provider_failed";
  /// A dynamic artifact registration was rejected.
  pub const INVALID_ARTIFACT: &str = "invalid_artifact";
  /// A provider entry or artifact could not be loaded.
  pub const ARTIFACT: &str = "artifact";
}

struct LoadedProvider {
  provider_id: ProviderId,
  instance: Box<dyn ProviderInstance>,
  config: GenericValue,
  code_key: Option<(ArtifactId, Version)>,
  update_mode: UpdateMode,
}

struct ReloadState {
  config: GenericValue,
  observation: ProviderObservation,
  completed: bool,
}

struct PluginRuntime {
  candidates: Vec<ProviderCandidate>,
  choice: Option<ProviderId>,
  effective: Option<ProviderId>,
  loaded: Option<LoadedProvider>,
  retained: Vec<LoadedProvider>,
  reload: Option<ReloadState>,
  status: PluginStatus,
  enabled: bool,
  recovery_required: bool,
  restart_required: bool,
}

impl PluginRuntime {
  fn new() -> Self {
    Self {
      candidates: Vec::new(),
      choice: None,
      effective: None,
      loaded: None,
      retained: Vec::new(),
      reload: None,
      status: PluginStatus::NotLoaded {
        reason: NotLoadedReason::Missing,
      },
      enabled: true,
      recovery_required: false,
      restart_required: false,
    }
  }
}

struct CodeState {
  base: CodeHandle,
  holders: usize,
}

struct ReleaseOutcome {
  recovery_required: bool,
  message: Option<String>,
}

/// The generic plugin loader.
pub struct Loader {
  host: Arc<ArtifactHost>,
  kernel: Option<fibrae::RuntimeHandle>,
  builtins: Vec<BuiltinArtifact>,
  dynamics: BTreeMap<(ArtifactId, Version), DynamicArtifactRegistration>,
  plugins: BTreeMap<PluginId, PluginRuntime>,
  diagnostics: Vec<LoaderDiagnostic>,
  reported_diagnostics: usize,
  code: BTreeMap<(ArtifactId, Version), CodeState>,
  registry: PluginRegistry,
}

impl std::fmt::Debug for Loader {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter
      .debug_struct("Loader")
      .field("plugins", &self.plugins.len())
      .field("artifacts", &self.artifacts().len())
      .field("in_progress", &self.in_progress())
      .finish_non_exhaustive()
  }
}

impl Loader {
  /// Create a loader from host, kernel, and built-in artifacts.
  pub fn new(config: LoaderConfig) -> Self {
    let mut loader = Self {
      host: config.host,
      kernel: config.kernel,
      builtins: config.builtins,
      dynamics: BTreeMap::new(),
      plugins: BTreeMap::new(),
      diagnostics: Vec::new(),
      reported_diagnostics: 0,
      code: BTreeMap::new(),
      registry: PluginRegistry::default(),
    };
    loader.rebuild_candidates();
    let plugin_ids: Vec<PluginId> = loader.plugins.keys().cloned().collect();
    for plugin_id in &plugin_ids {
      loader.resolve_effective(plugin_id, false);
    }
    let mut diagnostics = loader.validate_builtins();
    diagnostics.extend(loader.rebuild_registry());
    loader.diagnostics.extend(diagnostics);
    loader
  }

  /// Validate the built-in plugin declarations against the registry rules.
  fn validate_builtins(&self) -> Vec<LoaderDiagnostic> {
    let mut diagnostics = Vec::new();
    let mut trial = PluginRegistry::default();
    for artifact in &self.builtins {
      for plugin in &artifact.plugins {
        let registration = PluginRegistration {
          id: plugin.id.clone(),
          node_kind: Some(plugin.node_kind),
          schema: Some(plugin.schema.clone()),
          dependencies: plugin.dependencies.clone(),
          conflicts: plugin.conflicts.clone(),
        };
        if let Err(error) = trial.register(registration) {
          diagnostics.push(LoaderDiagnostic {
            code: codes::CONFLICT.to_owned(),
            plugin_id: Some(plugin.id.clone()),
            artifact: Some(artifact.id.clone()),
            message: error.to_string(),
            severity: Severity::Error,
          });
        }
      }
    }
    diagnostics
  }

  /// Register a dynamic artifact from its verified manifest.
  ///
  /// The manifest is validated against the plugin registry rules. A rejected
  /// registration is reported in the returned diagnostics and leaves the
  /// loader unchanged.
  pub fn register_dynamic_artifact(
    &mut self,
    registration: DynamicArtifactRegistration,
  ) -> Vec<LoaderDiagnostic> {
    let artifact_id = match ArtifactId::new(registration.manifest.id.clone()) {
      Ok(id) => id,
      Err(error) => {
        let diagnostic = LoaderDiagnostic {
          code: codes::INVALID_ARTIFACT.to_owned(),
          plugin_id: None,
          artifact: None,
          message: error.to_string(),
          severity: Severity::Error,
        };
        self.diagnostics.push(diagnostic.clone());
        return vec![diagnostic];
      }
    };
    // Validate the manifest's plugin declarations against the current
    // registry: node-kind conflicts, namespace-prefix conflicts, invalid IDs,
    // and invalid schemas are rejected before the registration is recorded.
    let mut conflicts = Vec::new();
    // Build a trial registry: the current registry plus this manifest's
    // plugin declarations and dependency IDs. The registry enforces node-kind
    // agreement, namespace-prefix rules, valid IDs, and schema structure.
    let mut trial = self.registry.clone();
    for plugin in &registration.manifest.plugins {
      let registration = PluginRegistration {
        id: plugin.id.clone(),
        node_kind: Some(plugin.node_kind),
        schema: Some(plugin.schema.clone()),
        dependencies: plugin.dependencies.clone(),
        conflicts: plugin.conflicts.clone(),
      };
      if let Err(error) = trial.register(registration) {
        conflicts.push(LoaderDiagnostic {
          code: codes::CONFLICT.to_owned(),
          plugin_id: Some(plugin.id.clone()),
          artifact: Some(artifact_id.clone()),
          message: error.to_string(),
          severity: Severity::Error,
        });
      }
    }
    if !conflicts.is_empty() {
      for diagnostic in &conflicts {
        self.diagnostics.push(diagnostic.clone());
      }
      self.reported_diagnostics = self.diagnostics.len();
      return conflicts;
    }
    let key = (artifact_id, registration.manifest.version.clone());
    // Provider identity carries the artifact ID, not its version, so only one
    // version of an artifact may be registered at a time. A version change is
    // a removal followed by a registration.
    let other_version = self
      .dynamics
      .keys()
      .find(|(existing, version)| existing == &key.0 && version != &key.1)
      .cloned();
    if let Some((existing, version)) = other_version {
      let diagnostic = LoaderDiagnostic {
        code: codes::CONFLICT.to_owned(),
        plugin_id: None,
        artifact: Some(existing),
        message: format!(
          "artifact is already registered at version {version}; remove it before registering version {}",
          key.1
        ),
        severity: Severity::Error,
      };
      self.diagnostics.push(diagnostic.clone());
      self.reported_diagnostics = self.diagnostics.len();
      return vec![diagnostic];
    }
    self.dynamics.insert(key, registration);
    self.rebuild_candidates();
    let diagnostics = self.rebuild_registry();
    for diagnostic in &diagnostics {
      self.diagnostics.push(diagnostic.clone());
    }
    self.reported_diagnostics = self.diagnostics.len();
    diagnostics
  }

  /// Remove a dynamic artifact registration and release its providers.
  pub fn remove_dynamic_artifact(&mut self, id: &ArtifactId) -> UnloadStatus {
    let reloading = self.reloads_in_progress_for(id);
    if reloading {
      let diagnostic = LoaderDiagnostic {
        code: codes::PROVIDER_FAILED.to_owned(),
        plugin_id: None,
        artifact: Some(id.clone()),
        message: "a reload is still in progress for this artifact".to_owned(),
        severity: Severity::Error,
      };
      self.diagnostics.push(diagnostic.clone());
      return UnloadStatus {
        artifact: id.clone(),
        code_handles: self.host.handles(id),
        release_failed: self.host.release_failed(id),
        reloads_in_progress: true,
        outcomes: Vec::new(),
        diagnostics: vec![diagnostic],
      };
    }
    let keys: Vec<(ArtifactId, Version)> = self
      .dynamics
      .keys()
      .filter(|(artifact, _)| artifact == id)
      .cloned()
      .collect();
    for key in keys {
      self.dynamics.remove(&key);
    }
    let (outcomes, mut diagnostics) = self.release_artifact_providers(id);
    self.rebuild_candidates();
    let plugin_ids: Vec<PluginId> = self.plugins.keys().cloned().collect();
    for plugin_id in &plugin_ids {
      self.resolve_effective(plugin_id, true);
    }
    for diagnostic in self.rebuild_registry() {
      self.diagnostics.push(diagnostic.clone());
      diagnostics.push(diagnostic);
    }
    self.prune_unused_plugins();
    UnloadStatus {
      artifact: id.clone(),
      code_handles: self.host.handles(id),
      release_failed: self.host.release_failed(id),
      reloads_in_progress: self.reloads_in_progress_for(id),
      outcomes,
      diagnostics,
    }
  }

  fn release_artifact_providers(
    &mut self,
    id: &ArtifactId,
  ) -> (Vec<PluginOutcome>, Vec<LoaderDiagnostic>) {
    let plugin_ids: Vec<PluginId> = self
      .plugins
      .iter()
      .filter(|(_, state)| {
        state
          .loaded
          .as_ref()
          .is_some_and(|loaded| loaded.provider_id.artifact == *id)
          || state
            .retained
            .iter()
            .any(|retained| retained.provider_id.artifact == *id)
      })
      .map(|(plugin_id, _)| plugin_id.clone())
      .collect();
    let mut outcomes = Vec::new();
    let diagnostics = Vec::new();
    for plugin_id in plugin_ids {
      let outcome = self.release_plugin(&plugin_id);
      outcomes.push(self.release_outcome(&plugin_id, outcome, PluginAction::Unloaded));
    }
    (outcomes, diagnostics)
  }

  /// Unload every loaded provider supplied by an artifact and report whether
  /// its code can be removed.
  pub fn unload_artifact(&mut self, id: &ArtifactId) -> UnloadStatus {
    let reloading: Vec<PluginId> = self
      .plugins
      .iter()
      .filter(|(_, state)| {
        state
          .reload
          .as_ref()
          .is_some_and(|reload| !reload.completed)
          && (state
            .loaded
            .as_ref()
            .is_some_and(|loaded| loaded.provider_id.artifact == *id)
            || state
              .candidates
              .iter()
              .any(|candidate| candidate.id.artifact == *id))
      })
      .map(|(plugin_id, _)| plugin_id.clone())
      .collect();
    let mut diagnostics = Vec::new();
    for plugin_id in &reloading {
      diagnostics.push(LoaderDiagnostic {
        code: codes::PROVIDER_FAILED.to_owned(),
        plugin_id: Some(plugin_id.clone()),
        artifact: Some(id.clone()),
        message: "a reload is still in progress for this plugin".to_owned(),
        severity: Severity::Error,
      });
    }
    for diagnostic in &diagnostics {
      self.diagnostics.push(diagnostic.clone());
    }
    if !reloading.is_empty() {
      return UnloadStatus {
        artifact: id.clone(),
        code_handles: self.host.handles(id),
        release_failed: self.host.release_failed(id),
        reloads_in_progress: true,
        outcomes: Vec::new(),
        diagnostics,
      };
    }
    let (outcomes, mut diagnostics) = self.release_artifact_providers(id);
    // The registration stays in place; only the loaded providers are
    // released. Re-resolution happens on the next reconcile or removal.
    for diagnostic in self.rebuild_registry() {
      self.diagnostics.push(diagnostic.clone());
      diagnostics.push(diagnostic);
    }
    UnloadStatus {
      artifact: id.clone(),
      code_handles: self.host.handles(id),
      release_failed: self.host.release_failed(id),
      reloads_in_progress: self.reloads_in_progress_for(id),
      outcomes,
      diagnostics,
    }
  }

  /// Enable or disable a plugin. Disabling releases its provider; enabling
  /// loads the effective provider on the next reconcile.
  pub fn set_enabled(&mut self, plugin_id: &PluginId, enabled: bool) {
    let state = self
      .plugins
      .entry(plugin_id.clone())
      .or_insert_with(PluginRuntime::new);
    state.enabled = enabled;
  }

  /// Select the effective provider for a plugin, or clear the explicit choice.
  pub fn set_choice(&mut self, plugin_id: &PluginId, choice: Option<ProviderId>) {
    let state = self
      .plugins
      .entry(plugin_id.clone())
      .or_insert_with(PluginRuntime::new);
    // Clearing the explicit choice falls back to the loaded provider when one
    // serves the plugin; otherwise the next resolution decides from the
    // candidates alone.
    if choice.is_none() {
      state.effective = state
        .loaded
        .as_ref()
        .map(|loaded| loaded.provider_id.clone());
    }
    state.choice = choice;
    self.resolve_effective(plugin_id, false);
    self.rebuild_registry();
  }

  /// Apply effective configurations and reconcile every plugin.
  pub fn reconcile(&mut self, configurations: &EffectiveConfigurations) -> LoaderReport {
    let mut report = LoaderReport::default();
    self.rebuild_candidates();
    for plugin_id in configurations.keys() {
      self
        .plugins
        .entry(plugin_id.clone())
        .or_insert_with(PluginRuntime::new);
    }
    let plugin_ids: Vec<PluginId> = self.plugins.keys().cloned().collect();
    for plugin_id in &plugin_ids {
      self.resolve_effective(plugin_id, false);
    }
    let order = self.reconcile_order();
    for plugin_id in order {
      let outcome = self.reconcile_plugin(&plugin_id, configurations.get(&plugin_id));
      report.outcomes.push(outcome);
    }
    report
      .outcomes
      .sort_by(|left, right| left.plugin_id.cmp(&right.plugin_id));
    for diagnostic in self.rebuild_registry() {
      self.diagnostics.push(diagnostic);
    }
    report.restart_required = self.plugins.values().any(|state| state.restart_required);
    report.recovery_required = self.plugins.values().any(|state| state.recovery_required);
    report.diagnostics = self.take_new_diagnostics();
    report
  }

  /// Advance reload observations without imposing a timeout.
  pub fn poll(&mut self) -> LoaderReport {
    let mut report = LoaderReport::default();
    let plugin_ids: Vec<PluginId> = self.plugins.keys().cloned().collect();
    for plugin_id in plugin_ids {
      let Some(state) = self.plugins.get_mut(&plugin_id) else {
        continue;
      };
      let Some(reload) = state.reload.as_mut() else {
        continue;
      };
      if reload.completed {
        continue;
      }
      let Some(loaded) = state.loaded.as_mut() else {
        continue;
      };
      let observation = loaded.instance.observe();
      reload.observation = observation.clone();
      let status = state.status;
      let mut outcome = if observation.failed {
        reload.completed = true;
        state.restart_required |= observation.restart_required;
        state.recovery_required = state.recovery_required || observation.recovery_required;
        let mut outcome = PluginOutcome::new(&plugin_id, PluginAction::Failed, status);
        outcome.message = Some("reload failed; old configuration remains active".to_owned());
        outcome
      } else if observation.restart_required {
        reload.completed = true;
        state.restart_required = true;
        let mut outcome = PluginOutcome::new(&plugin_id, PluginAction::Failed, status);
        outcome.message = Some("provider requires a process restart".to_owned());
        outcome
      } else if observation.new_ready && observation.old_ready {
        reload.completed = true;
        let config = reload.config.clone();
        if let Some(loaded) = state.loaded.as_mut() {
          loaded.config = config;
        }
        PluginOutcome::new(&plugin_id, PluginAction::Reloaded, status)
      } else {
        PluginOutcome::new(&plugin_id, PluginAction::Unchanged, status)
      };
      outcome.reload = Some(reload_status(
        &plugin_id,
        &reload.observation,
        reload.completed,
      ));
      outcome.restart_required = observation.restart_required;
      outcome.recovery_required = observation.recovery_required;
      report.outcomes.push(outcome);
    }
    report.restart_required = self.plugins.values().any(|state| state.restart_required);
    report.recovery_required = self.plugins.values().any(|state| state.recovery_required);
    report.diagnostics = self.take_new_diagnostics();
    report
  }

  /// Whether any provider reload is in progress.
  pub fn in_progress(&self) -> bool {
    self.plugins.values().any(|state| {
      state
        .reload
        .as_ref()
        .is_some_and(|reload| !reload.completed)
    })
  }

  /// Read-only plugin views in plugin-ID order.
  pub fn plugin_views(&self) -> Vec<PluginView> {
    self
      .plugins
      .iter()
      .map(|(plugin_id, state)| {
        let effective = state.effective.clone();
        let effective_candidate = effective.as_ref().and_then(|effective| {
          state
            .candidates
            .iter()
            .find(|candidate| &candidate.id == effective)
        });
        let reload = state
          .reload
          .as_ref()
          .map(|reload| reload_status(plugin_id, &reload.observation, reload.completed));
        PluginView {
          plugin_id: plugin_id.clone(),
          node_kind: effective_candidate
            .map(|candidate| candidate.node_kind)
            .or_else(|| {
              state
                .candidates
                .first()
                .map(|candidate| candidate.node_kind)
            }),
          status: state.status,
          effective_provider: effective,
          candidates: state.candidates.clone(),
          schema: effective_candidate.map(|candidate| candidate.schema.clone()),
          update_mode: effective_candidate.map(|candidate| candidate.update_mode),
          enabled: state.enabled,
          reload,
          recovery_required: state.recovery_required,
        }
      })
      .collect()
  }

  /// Provider candidates for a plugin ID, in deterministic order.
  pub fn candidates(&self, plugin_id: &PluginId) -> Vec<ProviderCandidate> {
    self
      .plugins
      .get(plugin_id)
      .map(|state| state.candidates.clone())
      .unwrap_or_default()
  }

  /// The effective provider for a plugin ID, if one is selected.
  pub fn effective_provider(&self, plugin_id: &PluginId) -> Option<ProviderId> {
    self
      .plugins
      .get(plugin_id)
      .and_then(|state| state.effective.clone())
  }

  /// The plugin registry describing every known plugin ID.
  pub fn registry(&self) -> PluginRegistry {
    self.registry.clone()
  }

  /// Read-only artifact views in artifact-ID order.
  pub fn artifacts(&self) -> Vec<LoaderArtifactView> {
    let mut views = Vec::new();
    for builtin in &self.builtins {
      let plugins: Vec<PluginId> = builtin
        .plugins
        .iter()
        .map(|plugin| plugin.id.clone())
        .collect();
      views.push(LoaderArtifactView {
        id: builtin.id.clone(),
        version: builtin.version.clone(),
        source: ProviderSource::Builtin,
        plugins,
        code_handles: 0,
        loaded: self.plugins.values().any(|state| {
          state
            .loaded
            .as_ref()
            .is_some_and(|loaded| loaded.provider_id.artifact == builtin.id)
            || state
              .retained
              .iter()
              .any(|retained| retained.provider_id.artifact == builtin.id)
        }),
        release_failed: false,
      });
    }
    for registration in self.dynamics.values() {
      let Ok(id) = ArtifactId::new(registration.manifest.id.clone()) else {
        continue;
      };
      let plugins: Vec<PluginId> = registration
        .manifest
        .plugins
        .iter()
        .map(|plugin| plugin.id.clone())
        .collect();
      views.push(LoaderArtifactView {
        id: id.clone(),
        version: registration.manifest.version.clone(),
        source: ProviderSource::Dynamic,
        plugins,
        code_handles: self.host.handles(&id),
        loaded: self.plugins.values().any(|state| {
          state
            .loaded
            .as_ref()
            .is_some_and(|loaded| loaded.provider_id.artifact == id)
            || state
              .retained
              .iter()
              .any(|retained| retained.provider_id.artifact == id)
        }),
        release_failed: self.host.release_failed(&id),
      });
    }
    views.sort_by(|left, right| {
      left
        .id
        .cmp(&right.id)
        .then_with(|| left.version.cmp(&right.version))
        .then_with(|| left.source.cmp(&right.source))
    });
    views
  }

  /// All diagnostics recorded so far.
  pub fn diagnostics(&self) -> Vec<LoaderDiagnostic> {
    self.diagnostics.clone()
  }

  // --- internals -------------------------------------------------------

  fn take_new_diagnostics(&mut self) -> Vec<LoaderDiagnostic> {
    let fresh = self.diagnostics[self.reported_diagnostics..].to_vec();
    self.reported_diagnostics = self.diagnostics.len();
    fresh
  }

  fn rebuild_candidates(&mut self) {
    for state in self.plugins.values_mut() {
      state.candidates.clear();
    }
    self.plugins.retain(|plugin_id, state| {
      let keep = state.loaded.is_some()
        || !state.retained.is_empty()
        || !state.enabled
        || state.choice.is_some()
        || state.recovery_required
        || state.status
          != PluginStatus::NotLoaded {
            reason: NotLoadedReason::Missing,
          };
      keep
        || self.builtins.iter().any(|artifact| {
          artifact
            .plugins
            .iter()
            .any(|plugin| &plugin.id == plugin_id)
        })
        || self.dynamics.values().any(|registration| {
          registration
            .manifest
            .plugins
            .iter()
            .any(|plugin| &plugin.id == plugin_id)
        })
    });
    let builtins = self.builtins.clone();
    for artifact in &builtins {
      for plugin in &artifact.plugins {
        let state = self
          .plugins
          .entry(plugin.id.clone())
          .or_insert_with(PluginRuntime::new);
        state.candidates.push(ProviderCandidate {
          id: ProviderId::builtin(artifact.id.clone(), plugin.id.clone()),
          artifact_version: artifact.version.clone(),
          node_kind: plugin.node_kind,
          schema: plugin.schema.clone(),
          dependencies: plugin.dependencies.clone(),
          conflicts: plugin.conflicts.clone(),
          update_mode: plugin.update_mode,
        });
      }
    }
    for registration in self.dynamics.values() {
      let Ok(artifact_id) = ArtifactId::new(registration.manifest.id.clone()) else {
        continue;
      };
      for plugin in &registration.manifest.plugins {
        let state = self
          .plugins
          .entry(plugin.id.clone())
          .or_insert_with(PluginRuntime::new);
        state.candidates.push(ProviderCandidate {
          id: ProviderId::dynamic(artifact_id.clone(), plugin.id.clone()),
          artifact_version: registration.manifest.version.clone(),
          node_kind: plugin.node_kind,
          schema: plugin.schema.clone(),
          dependencies: plugin.dependencies.clone(),
          conflicts: plugin.conflicts.clone(),
          update_mode: plugin.update_mode,
        });
      }
    }
    let dependency_ids: BTreeSet<PluginId> = self
      .plugins
      .values()
      .flat_map(|state| {
        state.candidates.iter().flat_map(|candidate| {
          candidate
            .dependencies
            .iter()
            .map(|dependency| dependency.id.clone())
        })
      })
      .collect();
    for dependency_id in dependency_ids {
      self
        .plugins
        .entry(dependency_id)
        .or_insert_with(PluginRuntime::new);
    }
    for state in self.plugins.values_mut() {
      state.candidates.sort_by(|left, right| {
        left
          .id
          .artifact
          .cmp(&right.id.artifact)
          .then_with(|| left.id.source.cmp(&right.id.source))
          .then_with(|| left.artifact_version.cmp(&right.artifact_version))
      });
    }
  }

  fn rebuild_registry(&mut self) -> Vec<LoaderDiagnostic> {
    let mut diagnostics = Vec::new();
    let mut registry = PluginRegistry::default();
    // Plugin IDs with a candidate are registered with the effective
    // candidate's node kind and schema (the first candidate when none is
    // effective). Dependency IDs are registered too, so composition can
    // classify them as known IDs even without a provider.
    let mut entries: Vec<(PluginId, PluginRegistration)> = Vec::new();
    for (plugin_id, state) in &self.plugins {
      let effective = state.effective.as_ref().and_then(|effective| {
        state
          .candidates
          .iter()
          .find(|candidate| &candidate.id == effective)
      });
      let Some(first) = effective.or_else(|| state.candidates.first()) else {
        continue;
      };
      entries.push((
        plugin_id.clone(),
        PluginRegistration {
          id: plugin_id.clone(),
          node_kind: Some(first.node_kind),
          schema: effective.map(|candidate| candidate.schema.clone()),
          dependencies: first.dependencies.clone(),
          conflicts: first.conflicts.clone(),
        },
      ));
    }
    for (plugin_id, registration) in entries {
      if let Err(error) = registry.register(registration) {
        diagnostics.push(LoaderDiagnostic {
          code: codes::CONFLICT.to_owned(),
          plugin_id: Some(plugin_id),
          artifact: None,
          message: error.to_string(),
          severity: Severity::Error,
        });
      }
    }
    self.registry = registry;
    diagnostics
  }

  fn prune_unused_plugins(&mut self) {
    self.plugins.retain(|_, state| {
      !state.candidates.is_empty()
        || state.loaded.is_some()
        || !state.retained.is_empty()
        || state.choice.is_some()
        || state.recovery_required
        || state.status
          != PluginStatus::NotLoaded {
            reason: NotLoadedReason::Missing,
          }
    });
  }

  /// Resolve the effective provider for one plugin.
  ///
  /// An explicit choice naming a candidate wins. Otherwise an existing
  /// effective provider is kept while it remains a candidate, so a new
  /// candidate never displaces it. Without an existing effective provider a
  /// sole candidate becomes effective; several candidates with none effective
  /// stay unresolved and report Conflict. Passing drop_existing re-resolves
  /// from scratch, used when a choice is cleared or the effective artifact is
  /// removed.
  fn resolve_effective(&mut self, plugin_id: &PluginId, drop_existing: bool) {
    let Some(state) = self.plugins.get_mut(plugin_id) else {
      return;
    };
    let has = |state: &PluginRuntime, id: &ProviderId| {
      state.candidates.iter().any(|candidate| &candidate.id == id)
    };
    // An explicit choice wins when it names a candidate.
    if let Some(choice) = state.choice.clone()
      && has(state, &choice)
    {
      state.effective = Some(choice);
      return;
    }
    if !drop_existing {
      // An existing effective provider is never displaced by a new candidate.
      if let Some(effective) = state.effective.clone()
        && has(state, &effective)
      {
        return;
      }
    }
    // A sole candidate becomes effective; several with none effective is a
    // conflict.
    state.effective = match state.candidates.as_slice() {
      [] => None,
      [only] => Some(only.id.clone()),
      _ => None,
    };
  }

  fn reconcile_order(&self) -> Vec<PluginId> {
    let mut remaining: Vec<PluginId> = self.plugins.keys().cloned().collect();
    let mut ordered = Vec::with_capacity(remaining.len());
    let mut placed: BTreeSet<PluginId> = BTreeSet::new();
    while !remaining.is_empty() {
      let mut progressed = false;
      let mut next = Vec::new();
      for plugin_id in remaining {
        let dependencies = self.dependencies_for(&plugin_id);
        let ready = dependencies.iter().all(|dependency| {
          placed.contains(&dependency.id) || !self.plugins.contains_key(&dependency.id)
        });
        if ready {
          placed.insert(plugin_id.clone());
          ordered.push(plugin_id);
          progressed = true;
        } else {
          next.push(plugin_id);
        }
      }
      if !progressed {
        next.sort();
        ordered.extend(next);
        break;
      }
      remaining = next;
    }
    ordered
  }

  fn dependencies_for(&self, plugin_id: &PluginId) -> Vec<fibrae_config::PluginDependency> {
    let Some(state) = self.plugins.get(plugin_id) else {
      return Vec::new();
    };
    state
      .effective
      .as_ref()
      .and_then(|effective| {
        state
          .candidates
          .iter()
          .find(|candidate| &candidate.id == effective)
      })
      .or_else(|| state.candidates.first())
      .map(|candidate| candidate.dependencies.clone())
      .unwrap_or_default()
  }

  fn evaluate_block_reason(&self, plugin_id: &PluginId) -> Option<NotLoadedReason> {
    let state = self.plugins.get(plugin_id)?;
    if !state.enabled {
      return Some(NotLoadedReason::Disabled);
    }
    if state.recovery_required && state.loaded.is_none() {
      return Some(NotLoadedReason::RecoveryRequired);
    }
    if state.candidates.is_empty() {
      return Some(NotLoadedReason::Missing);
    }
    let Some(effective) = &state.effective else {
      return Some(NotLoadedReason::Conflict);
    };
    let Some(candidate) = state
      .candidates
      .iter()
      .find(|candidate| &candidate.id == effective)
    else {
      return Some(NotLoadedReason::Missing);
    };
    for dependency in &candidate.dependencies {
      let Some(dependency_state) = self.plugins.get(&dependency.id) else {
        return Some(NotLoadedReason::DependencyMissing);
      };
      if dependency_state.status != PluginStatus::Loaded {
        return Some(NotLoadedReason::DependencyMissing);
      }
      let Some(dependency_provider) = &dependency_state.effective else {
        return Some(NotLoadedReason::DependencyMissing);
      };
      let Some(dependency_candidate) = dependency_state
        .candidates
        .iter()
        .find(|candidate| &candidate.id == dependency_provider)
      else {
        return Some(NotLoadedReason::DependencyMissing);
      };
      if !requirement_matches(
        &dependency.requirement,
        &dependency_candidate.artifact_version,
      ) {
        return Some(NotLoadedReason::DependencyMissing);
      }
    }
    for other_id in self.plugins.keys() {
      if other_id == plugin_id {
        continue;
      }
      let Some(other) = self.plugins.get(other_id) else {
        continue;
      };
      if other.status != PluginStatus::Loaded {
        continue;
      }
      if candidate.conflicts.contains(other_id) {
        return Some(NotLoadedReason::Conflict);
      }
      let other_conflicts = other
        .effective
        .as_ref()
        .and_then(|effective| {
          other
            .candidates
            .iter()
            .find(|candidate| &candidate.id == effective)
        })
        .or_else(|| other.candidates.first())
        .map(|candidate| candidate.conflicts.clone())
        .unwrap_or_default();
      if other_conflicts.contains(plugin_id) {
        return Some(NotLoadedReason::Conflict);
      }
    }
    None
  }

  fn reconcile_plugin(
    &mut self,
    plugin_id: &PluginId,
    input: Option<&PluginConfigInput>,
  ) -> PluginOutcome {
    // Retry releasing any provider whose earlier release failed.
    if self
      .plugins
      .get(plugin_id)
      .is_some_and(|state| !state.retained.is_empty())
    {
      let release = self.retry_retained(plugin_id);
      if release.recovery_required {
        let serving = self
          .plugins
          .get(plugin_id)
          .is_some_and(|state| state.loaded.is_some());
        let state = self
          .plugins
          .get_mut(plugin_id)
          .expect("plugin state exists");
        let status = if serving {
          state.status = PluginStatus::Loaded;
          PluginStatus::Loaded
        } else {
          state.status = PluginStatus::NotLoaded {
            reason: NotLoadedReason::RecoveryRequired,
          };
          state.status
        };
        let mut outcome = PluginOutcome::new(plugin_id, PluginAction::Failed, status);
        outcome.message = release.message;
        outcome.recovery_required = true;
        return outcome;
      }
    }
    let Some(state) = self.plugins.get(plugin_id) else {
      return PluginOutcome::new(
        plugin_id,
        PluginAction::Unchanged,
        PluginStatus::NotLoaded {
          reason: NotLoadedReason::Missing,
        },
      );
    };
    let enabled = state.enabled;
    let has_loaded = state.loaded.is_some();
    if !enabled {
      if has_loaded {
        let release = self.release_plugin(plugin_id);
        let state = self
          .plugins
          .get_mut(plugin_id)
          .expect("plugin state exists");
        let status = if release.recovery_required {
          state.recovery_required = true;
          PluginStatus::NotLoaded {
            reason: NotLoadedReason::RecoveryRequired,
          }
        } else {
          PluginStatus::NotLoaded {
            reason: NotLoadedReason::Disabled,
          }
        };
        state.status = status;
        let mut outcome = PluginOutcome::new(
          plugin_id,
          if release.recovery_required {
            PluginAction::Failed
          } else {
            PluginAction::Disabled
          },
          status,
        );
        outcome.message = release.message;
        outcome.recovery_required = release.recovery_required;
        return outcome;
      }
      let state = self
        .plugins
        .get_mut(plugin_id)
        .expect("plugin state exists");
      let status = if state.recovery_required {
        PluginStatus::NotLoaded {
          reason: NotLoadedReason::RecoveryRequired,
        }
      } else {
        PluginStatus::NotLoaded {
          reason: NotLoadedReason::Disabled,
        }
      };
      state.status = status;
      return PluginOutcome::new(plugin_id, PluginAction::Disabled, status);
    }
    if let Some(reason) = self.evaluate_block_reason(plugin_id) {
      if has_loaded {
        let release = self.release_plugin(plugin_id);
        let state = self
          .plugins
          .get_mut(plugin_id)
          .expect("plugin state exists");
        let status = if release.recovery_required {
          state.recovery_required = true;
          PluginStatus::NotLoaded {
            reason: NotLoadedReason::RecoveryRequired,
          }
        } else {
          PluginStatus::NotLoaded { reason }
        };
        state.status = status;
        let mut outcome = PluginOutcome::new(
          plugin_id,
          if release.recovery_required {
            PluginAction::Failed
          } else {
            PluginAction::Unloaded
          },
          status,
        );
        outcome.message = release.message;
        outcome.recovery_required = release.recovery_required;
        return outcome;
      }
      let state = self
        .plugins
        .get_mut(plugin_id)
        .expect("plugin state exists");
      state.status = PluginStatus::NotLoaded { reason };
      return PluginOutcome::new(
        plugin_id,
        PluginAction::Unchanged,
        PluginStatus::NotLoaded { reason },
      );
    }
    // Effective provider is loadable.
    let effective = self.plugins[plugin_id]
      .effective
      .clone()
      .expect("block reason ensured an effective provider");
    let candidate = self.plugins[plugin_id]
      .candidates
      .iter()
      .find(|candidate| candidate.id == effective)
      .cloned()
      .expect("effective provider is a candidate");
    let config = match input {
      Some(PluginConfigInput::Value(value)) => value.clone(),
      Some(PluginConfigInput::Invalid) => {
        return self.handle_invalid_config(plugin_id);
      }
      // A provider with no configuration input receives the empty generic
      // value; its own schema defaults, when it wants them, are the provider's
      // concern, and a dictionary or array has no single default mapping.
      None => GenericValue::Null,
    };
    let loaded_same = self.plugins[plugin_id]
      .loaded
      .as_ref()
      .is_some_and(|loaded| loaded.provider_id == effective);
    if !loaded_same {
      return self.load_or_switch(plugin_id, &candidate, config);
    }
    let current_config = self.plugins[plugin_id]
      .loaded
      .as_ref()
      .map(|loaded| loaded.config.clone());
    if current_config.as_ref() == Some(&config) {
      let state = self
        .plugins
        .get_mut(plugin_id)
        .expect("plugin state exists");
      state.status = PluginStatus::Loaded;
      return PluginOutcome::new(plugin_id, PluginAction::Unchanged, PluginStatus::Loaded);
    }
    if let Some(reload) = self.plugins[plugin_id].reload.as_ref()
      && !reload.completed
      && reload.config == config
    {
      let state = self.plugins.get(plugin_id).expect("plugin state exists");
      let mut outcome = PluginOutcome::new(plugin_id, PluginAction::Unchanged, state.status);
      outcome.reload = state
        .reload
        .as_ref()
        .map(|reload| reload_status(plugin_id, &reload.observation, reload.completed));
      return outcome;
    }
    let update_mode = self.plugins[plugin_id]
      .loaded
      .as_ref()
      .map(|loaded| loaded.update_mode)
      .unwrap_or(UpdateMode::Reload);
    match update_mode {
      UpdateMode::InPlace => self.configure_in_place(plugin_id, config),
      UpdateMode::Reload => self.reload_provider(plugin_id, config),
    }
  }

  fn handle_invalid_config(&mut self, plugin_id: &PluginId) -> PluginOutcome {
    let has_loaded = self.plugins[plugin_id].loaded.is_some();
    if has_loaded {
      let state = self
        .plugins
        .get_mut(plugin_id)
        .expect("plugin state exists");
      state.status = PluginStatus::Loaded;
      let mut outcome =
        PluginOutcome::new(plugin_id, PluginAction::Unchanged, PluginStatus::Loaded);
      outcome.message = Some("configuration is invalid; keeping the active provider".to_owned());
      return outcome;
    }
    let state = self
      .plugins
      .get_mut(plugin_id)
      .expect("plugin state exists");
    let status = PluginStatus::NotLoaded {
      reason: NotLoadedReason::LoadFailed,
    };
    state.status = status;
    let mut outcome = PluginOutcome::new(plugin_id, PluginAction::Failed, status);
    outcome.message = Some("configuration is invalid".to_owned());
    outcome
  }

  fn load_or_switch(
    &mut self,
    plugin_id: &PluginId,
    candidate: &ProviderCandidate,
    config: GenericValue,
  ) -> PluginOutcome {
    let old_loaded = self.plugins[plugin_id].loaded.is_some();
    match self.load_provider(candidate, &config) {
      Ok(loaded) => {
        let mut outcome = PluginOutcome::new(plugin_id, PluginAction::Loaded, PluginStatus::Loaded);
        let mut recovery = false;
        if old_loaded {
          let release = self.release_plugin(plugin_id);
          recovery = release.recovery_required;
          if release.recovery_required {
            outcome.message = release.message;
          }
        }
        let state = self
          .plugins
          .get_mut(plugin_id)
          .expect("plugin state exists");
        state.loaded = Some(loaded);
        state.effective = Some(candidate.id.clone());
        state.status = PluginStatus::Loaded;
        state.reload = None;
        state.restart_required = false;
        if recovery {
          state.recovery_required = true;
        }
        outcome.status = PluginStatus::Loaded;
        outcome.recovery_required = recovery;
        outcome
      }
      Err((reason, error)) => {
        if old_loaded {
          // A failed provider switch leaves the old provider effective.
          let state = self
            .plugins
            .get_mut(plugin_id)
            .expect("plugin state exists");
          state.effective = state
            .loaded
            .as_ref()
            .map(|loaded| loaded.provider_id.clone());
          state.status = PluginStatus::Loaded;
          state.restart_required |= error.restart_required;
          state.recovery_required |= error.recovery_required;
          let mut outcome =
            PluginOutcome::new(plugin_id, PluginAction::Failed, PluginStatus::Loaded);
          outcome.message = Some(error.message);
          outcome.restart_required = error.restart_required;
          outcome.recovery_required = error.recovery_required;
          return outcome;
        }
        let status = PluginStatus::NotLoaded { reason };
        let state = self
          .plugins
          .get_mut(plugin_id)
          .expect("plugin state exists");
        state.status = status;
        state.restart_required = reason == NotLoadedReason::RestartRequired;
        let mut outcome = PluginOutcome::new(plugin_id, PluginAction::Failed, status);
        outcome.message = Some(error.message);
        outcome.restart_required = reason == NotLoadedReason::RestartRequired;
        outcome.recovery_required = reason == NotLoadedReason::RecoveryRequired;
        outcome
      }
    }
  }

  fn configure_in_place(&mut self, plugin_id: &PluginId, config: GenericValue) -> PluginOutcome {
    let result = self.plugins.get_mut(plugin_id).and_then(|state| {
      state
        .loaded
        .as_mut()
        .map(|loaded| loaded.instance.configure(config.clone()))
    });
    match result {
      Some(Ok(())) => {
        let state = self
          .plugins
          .get_mut(plugin_id)
          .expect("plugin state exists");
        if let Some(loaded) = state.loaded.as_mut() {
          loaded.config = config;
        }
        state.status = PluginStatus::Loaded;
        PluginOutcome::new(plugin_id, PluginAction::Configured, PluginStatus::Loaded)
      }
      Some(Err(error)) => {
        // Configure failure keeps the old configuration active.
        let state = self
          .plugins
          .get_mut(plugin_id)
          .expect("plugin state exists");
        state.restart_required |= error.restart_required;
        state.recovery_required |= error.recovery_required;
        let mut outcome = PluginOutcome::new(plugin_id, PluginAction::Failed, PluginStatus::Loaded);
        outcome.message = Some(error.message);
        outcome.restart_required = error.restart_required;
        outcome.recovery_required = error.recovery_required;
        outcome
      }
      None => PluginOutcome::new(plugin_id, PluginAction::Unchanged, PluginStatus::Loaded),
    }
  }

  fn reload_provider(&mut self, plugin_id: &PluginId, config: GenericValue) -> PluginOutcome {
    let result = self.plugins.get_mut(plugin_id).and_then(|state| {
      state
        .loaded
        .as_mut()
        .map(|loaded| loaded.instance.reload(config.clone()))
    });
    match result {
      Some(Ok(())) => {
        let state = self
          .plugins
          .get_mut(plugin_id)
          .expect("plugin state exists");
        // The provider owns the handoff. Observe its readiness once without
        // waiting; further observation advances through poll.
        let observation = state
          .loaded
          .as_mut()
          .map(|loaded| loaded.instance.observe())
          .unwrap_or_else(|| ProviderObservation::idle(""));
        if observation.failed || observation.restart_required {
          state.restart_required = observation.restart_required;
          state.recovery_required = state.recovery_required || observation.recovery_required;
          state.status = PluginStatus::Loaded;
          let mut outcome =
            PluginOutcome::new(plugin_id, PluginAction::Failed, PluginStatus::Loaded);
          outcome.message = Some(if observation.restart_required {
            "provider requires a process restart".to_owned()
          } else {
            "reload failed; old configuration remains active".to_owned()
          });
          outcome.restart_required = observation.restart_required;
          outcome.recovery_required = observation.recovery_required;
          outcome.reload = Some(reload_status(plugin_id, &observation, true));
          return outcome;
        }
        let completed = observation.new_ready && observation.old_ready;
        let reload = reload_status(plugin_id, &observation, completed);
        if completed && let Some(loaded) = state.loaded.as_mut() {
          loaded.config = config.clone();
        }
        state.reload = Some(ReloadState {
          config,
          observation,
          completed,
        });
        state.status = PluginStatus::Loaded;
        let mut outcome =
          PluginOutcome::new(plugin_id, PluginAction::Reloaded, PluginStatus::Loaded);
        outcome.reload = Some(reload);
        outcome
      }
      Some(Err(error)) => {
        // Failed reload keeps the old provider and configuration.
        let state = self
          .plugins
          .get_mut(plugin_id)
          .expect("plugin state exists");
        state.restart_required |= error.restart_required;
        state.recovery_required |= error.recovery_required;
        let mut outcome = PluginOutcome::new(plugin_id, PluginAction::Failed, PluginStatus::Loaded);
        outcome.message = Some(error.message);
        outcome.restart_required = error.restart_required;
        outcome.recovery_required = error.recovery_required;
        outcome
      }
      None => PluginOutcome::new(plugin_id, PluginAction::Unchanged, PluginStatus::Loaded),
    }
  }

  fn load_provider(
    &mut self,
    candidate: &ProviderCandidate,
    config: &GenericValue,
  ) -> Result<LoadedProvider, (NotLoadedReason, ProviderError)> {
    let mut code_key = None;
    let provider: Arc<dyn Provider> = match candidate.id.source {
      ProviderSource::Builtin => {
        let plugin = self
          .builtins
          .iter()
          .find(|artifact| artifact.id == candidate.id.artifact)
          .and_then(|artifact| {
            artifact
              .plugins
              .iter()
              .find(|plugin| plugin.id == candidate.id.plugin_id)
          })
          .cloned();
        let Some(plugin) = plugin else {
          return Err((
            NotLoadedReason::LoadFailed,
            ProviderError::new("built-in plugin is not registered"),
          ));
        };
        Arc::clone(&plugin.provider)
      }
      ProviderSource::Dynamic => {
        let key = (
          candidate.id.artifact.clone(),
          candidate.artifact_version.clone(),
        );
        let Some(registration) = self.dynamics.get(&key).cloned() else {
          return Err((
            NotLoadedReason::Missing,
            ProviderError::new("dynamic artifact is not registered"),
          ));
        };
        let Some(plugin) = registration
          .manifest
          .plugins
          .iter()
          .find(|plugin| plugin.id == candidate.id.plugin_id)
        else {
          return Err((
            NotLoadedReason::Missing,
            ProviderError::new("dynamic plugin is not in the manifest"),
          ));
        };
        if let Err(error) = self.acquire_code(&key, &registration) {
          let reason = match &error {
            ArtifactError::TrustDenied(_) => NotLoadedReason::TrustDenied,
            ArtifactError::AbiMismatch(_) => NotLoadedReason::AbiMismatch,
            _ => NotLoadedReason::LoadFailed,
          };
          return Err((reason, ProviderError::new(error.to_string())));
        }
        code_key = Some(key);
        Arc::new(AbiProvider::new(plugin.provider_entry.clone()))
      }
    };
    let host = ProviderHost {
      artifact: candidate.id.artifact.clone(),
      plugin_id: candidate.id.plugin_id.clone(),
      kernel: self.kernel.clone(),
      code: code_key
        .as_ref()
        .and_then(|key| self.code.get(key))
        .map(|state| state.base.clone()),
    };
    match provider.load(config.clone(), &host) {
      Ok(mut instance) => {
        let observation = instance.observe();
        if observation.restart_required {
          // The provider reports that this process cannot replace the code.
          match instance.release() {
            Ok(()) => {
              drop(instance);
              if let Some(key) = &code_key {
                self.release_unused_code(key);
              }
              return Err((
                NotLoadedReason::RestartRequired,
                ProviderError::restart_required("provider requires a process restart"),
              ));
            }
            Err(error) => {
              // The new provider could not be released; its code stays
              // mapped and the loader reports recovery required.
              drop(instance);
              return Err((
                NotLoadedReason::RecoveryRequired,
                ProviderError::recovery_required(format!(
                  "provider reported restart required and its release failed: {}",
                  error.message
                )),
              ));
            }
          }
        }
        if let Some(key) = &code_key
          && let Some(state) = self.code.get_mut(key)
        {
          state.holders += 1;
        }
        Ok(LoadedProvider {
          provider_id: candidate.id.clone(),
          instance,
          config: config.clone(),
          code_key,
          update_mode: candidate.update_mode,
        })
      }
      Err(error) => {
        if let Some(key) = &code_key {
          self.release_unused_code(key);
        }
        if error.abi_mismatch {
          return Err((NotLoadedReason::AbiMismatch, error));
        }
        if error.restart_required {
          return Err((NotLoadedReason::RestartRequired, error));
        }
        if error.recovery_required {
          return Err((NotLoadedReason::RecoveryRequired, error));
        }
        Err((NotLoadedReason::LoadFailed, error))
      }
    }
  }

  fn acquire_code(
    &mut self,
    key: &(ArtifactId, Version),
    registration: &DynamicArtifactRegistration,
  ) -> Result<(), ArtifactError> {
    if self.code.contains_key(key) {
      return Ok(());
    }
    let descriptor = ArtifactDescriptor {
      id: key.0.clone(),
      version: key.1.to_string(),
      abi: registration.manifest.abi.clone(),
      source: {
        let mut source = registration.source.clone();
        if source.path.is_none() {
          source.path = Some(registration.payload_path.clone());
        }
        source
      },
    };
    let handle = self.host.load(descriptor)?;
    self.code.insert(
      key.clone(),
      CodeState {
        base: handle,
        holders: 0,
      },
    );
    Ok(())
  }

  fn release_unused_code(&mut self, key: &(ArtifactId, Version)) {
    let unused = self.code.get(key).is_some_and(|state| state.holders == 0);
    if unused && let Some(state) = self.code.remove(key) {
      let _ = state.base.release();
    }
  }

  fn release_code_holder(&mut self, key: &(ArtifactId, Version)) -> ReleaseOutcome {
    let Some(state) = self.code.get_mut(key) else {
      return ReleaseOutcome {
        recovery_required: false,
        message: None,
      };
    };
    state.holders = state.holders.saturating_sub(1);
    if state.holders > 0 {
      return ReleaseOutcome {
        recovery_required: false,
        message: None,
      };
    }
    let state = self.code.remove(key).expect("code state exists");
    match state.base.release() {
      Ok(()) => ReleaseOutcome {
        recovery_required: false,
        message: None,
      },
      Err(error) => ReleaseOutcome {
        recovery_required: true,
        message: Some(format!("artifact code release failed: {error}")),
      },
    }
  }

  fn release_plugin(&mut self, plugin_id: &PluginId) -> ReleaseOutcome {
    let Some(state) = self.plugins.remove(plugin_id) else {
      return ReleaseOutcome {
        recovery_required: false,
        message: None,
      };
    };
    let mut state = state;
    let mut recovery = false;
    let mut message = None;
    // Retry retained providers first.
    let (retained_outcome, still_retained) = self.release_retained(state.retained);
    state.retained = still_retained;
    recovery |= retained_outcome.recovery_required;
    if retained_outcome.message.is_some() {
      message = retained_outcome.message;
    }
    if let Some(loaded) = state.loaded.take() {
      let LoadedProvider {
        provider_id,
        mut instance,
        config,
        code_key,
        update_mode,
      } = loaded;
      match instance.release() {
        Ok(()) => {
          drop(instance);
          if let Some(key) = code_key {
            let outcome = self.release_code_holder(&key);
            if outcome.recovery_required {
              recovery = true;
              message = outcome.message;
            }
          }
        }
        Err(error) => {
          // Release failure keeps the provider loaded and the code mapped.
          recovery = true;
          message = Some(error.message);
          state.retained.push(LoadedProvider {
            provider_id,
            instance,
            config,
            code_key,
            update_mode,
          });
        }
      }
    }
    state.recovery_required = recovery || !state.retained.is_empty();
    // A release ends any reload handoff that was in progress; a completed
    // handoff is no longer observable through this state.
    state.reload = None;
    if state.loaded.is_none() && state.retained.is_empty() {
      state.restart_required = false;
    }
    self.plugins.insert(plugin_id.clone(), state);
    ReleaseOutcome {
      recovery_required: recovery,
      message,
    }
  }

  /// Retry releasing providers kept from an earlier failed release without
  /// touching the provider that currently serves the plugin.
  fn retry_retained(&mut self, plugin_id: &PluginId) -> ReleaseOutcome {
    let Some(retained) = self
      .plugins
      .get_mut(plugin_id)
      .map(|state| std::mem::take(&mut state.retained))
    else {
      return ReleaseOutcome {
        recovery_required: false,
        message: None,
      };
    };
    let (outcome, still_retained) = self.release_retained(retained);
    if let Some(state) = self.plugins.get_mut(plugin_id) {
      state.retained = still_retained;
      if !outcome.recovery_required {
        state.recovery_required = false;
      }
    }
    outcome
  }

  fn release_retained(
    &mut self,
    retained: Vec<LoadedProvider>,
  ) -> (ReleaseOutcome, Vec<LoadedProvider>) {
    let mut recovery = false;
    let mut message = None;
    let mut still_retained = Vec::new();
    for mut provider in retained {
      match provider.instance.release() {
        Ok(()) => {
          drop(provider.instance);
          if let Some(key) = provider.code_key.take() {
            let outcome = self.release_code_holder(&key);
            if outcome.recovery_required {
              recovery = true;
              message = outcome.message;
            }
          }
        }
        Err(error) => {
          recovery = true;
          message = Some(error.message);
          still_retained.push(provider);
        }
      }
    }
    (
      ReleaseOutcome {
        recovery_required: recovery,
        message,
      },
      still_retained,
    )
  }

  fn release_outcome(
    &mut self,
    plugin_id: &PluginId,
    release: ReleaseOutcome,
    action: PluginAction,
  ) -> PluginOutcome {
    let state = self
      .plugins
      .get_mut(plugin_id)
      .expect("plugin state exists after release");
    let status = PluginStatus::NotLoaded {
      reason: if release.recovery_required {
        NotLoadedReason::RecoveryRequired
      } else {
        NotLoadedReason::Missing
      },
    };
    state.status = status;
    let mut outcome = PluginOutcome::new(
      plugin_id,
      if release.recovery_required {
        PluginAction::Failed
      } else {
        action
      },
      status,
    );
    outcome.message = release.message;
    outcome.recovery_required = release.recovery_required;
    outcome
  }

  fn reloads_in_progress_for(&self, id: &ArtifactId) -> bool {
    self.plugins.values().any(|state| {
      state
        .reload
        .as_ref()
        .is_some_and(|reload| !reload.completed)
        && (state
          .loaded
          .as_ref()
          .is_some_and(|loaded| loaded.provider_id.artifact == *id)
          || state
            .candidates
            .iter()
            .any(|candidate| candidate.id.artifact == *id))
    })
  }
}

fn reload_status(
  plugin_id: &PluginId,
  observation: &ProviderObservation,
  completed: bool,
) -> ReloadStatus {
  ReloadStatus {
    plugin_id: plugin_id.clone(),
    state: observation.state.clone(),
    new_ready: observation.new_ready,
    old_ready: observation.old_ready,
    failed: observation.failed,
    completed,
  }
}

fn requirement_matches(requirement: &str, version: &Version) -> bool {
  match VersionReq::parse(requirement) {
    Ok(requirement) => requirement.matches(version),
    Err(_) => false,
  }
}
