//! Headless plugin manager: preview, direct operations, provider selection,
//! plugin enablement, configuration facade, and durable history.
//!
//! The manager owns selection (selected and previous versions), provider
//! choices, plugin enablement, durable state, a recovery journal, and audit
//! history. The immutable package store owns installed files and verification
//! records; the loader owns providers, effective selection, reload boundaries,
//! and code-handle lifetime; the artifact host owns loaded code.
//!
//! A host passes a request to [`Manager::preview`] for a read-only summary and
//! a transient [`Fingerprint`], then calls [`Manager::execute`] with that
//! fingerprint. Validation and the first load happen synchronously; provider
//! reloads and uninstall waits may continue, in which case execute returns an
//! [`OperationHandle`] whose state is [`OperationState::InProgress`] and whose
//! [`OperationHandle::poll`] advances observations until completion.
//!
//! The manager serializes durable-state mutations with a cross-manager state
//! lock. A reentrant call while an operation is in progress reports
//! [`ManagerError::Busy`]. The loader is taken out of its slot for the
//! duration of any call that invokes a provider callback, so no in-memory
//! manager lock is held while provider code runs; views read the cached
//! plugin, artifact, and registry snapshots during that window.
//!
//! No UI, CLI, configuration format parser, network client, or Git client is
//! part of this crate's normal dependencies.

#![expect(
  clippy::expect_used,
  reason = "the manager's own locks are never held across callbacks; a poisoned lock is unrecoverable"
)]

mod config;
mod errors;
mod helpers;
mod intent;
mod operations;
mod state;
mod types;

use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};

use fibrae::RuntimeHandle;
use fibrae_artifacts::{ArtifactHost, ArtifactSource};
use fibrae_config::{
  ConfigError, DeclarationChain, Diagnostic, PluginId, PluginRegistry, PluginSchema,
};
use fibrae_distribution::{
  InstalledPackage, LocalPackage, PackageStore, Sources, TrustPolicy as PackageTrustPolicy,
  VerificationReport, read_local_package, verify_local_package,
};
use fibrae_loader::{
  BuiltinArtifact, DynamicArtifactRegistration, Loader, LoaderArtifactView, LoaderConfig,
};

pub use config::{ConfigSetup, Configuration};
pub use errors::{ManagerError, codes};
pub use fibrae_loader::{
  PluginAction, PluginOutcome, PluginStatus, PluginView, ProviderCandidate, ProviderId,
  ProviderSource,
};
pub use operations::OperationHandle;
pub use types::*;

use config::{AppliedConfiguration, ConfigurationState, empty_hash};
use helpers::{compose_registry, configuration_inputs, loader_diagnostics};
use operations::OperationRecord;
use state::{
  State, StateLock, load_state, read_journal, recovery_entry, remove_journal, trim_history,
  write_state_only,
};

/// Manager configuration supplied by the host.
pub struct ManagerConfig {
  /// Manager state directory.
  pub root: PathBuf,
  /// Artifact host that loads and releases code handles.
  pub host: Arc<ArtifactHost>,
  /// Trust policy for package verification.
  pub trust: PackageTrustPolicy,
  /// Local package sources.
  pub sources: Sources,
  /// Optional configuration format and root files.
  pub config: Option<ConfigSetup>,
  /// Built-in artifacts embedded in the host binary.
  pub builtins: Vec<BuiltinArtifact>,
  /// Optional kernel runtime handle passed to providers.
  pub kernel: Option<RuntimeHandle>,
  /// Optional sink notified of committed operations.
  pub events: Option<Arc<dyn EventSink>>,
}

impl std::fmt::Debug for ManagerConfig {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter
      .debug_struct("ManagerConfig")
      .field("root", &self.root)
      .field("config", &self.config)
      .field("builtins", &self.builtins.len())
      .field("events", &self.events.is_some())
      .finish_non_exhaustive()
  }
}

/// Shared manager state. Handles and clones of the manager share it.
pub(crate) struct Inner {
  pub(crate) root: PathBuf,
  pub(crate) host: Arc<ArtifactHost>,
  pub(crate) trust: PackageTrustPolicy,
  pub(crate) sources: Sources,
  pub(crate) config: Option<ConfigSetup>,
  pub(crate) events: Option<Arc<dyn EventSink>>,
  pub(crate) store: PackageStore,
  /// The loader is taken out of this slot for the duration of any call that
  /// invokes a provider callback, so no in-memory manager lock is held while
  /// provider code runs. It is restored on success and on error.
  pub(crate) loader: Mutex<Option<Loader>>,
  pub(crate) state: Mutex<State>,
  pub(crate) configuration: Mutex<ConfigurationState>,
  pub(crate) startup: Mutex<Vec<Diagnostic>>,
  pub(crate) views: Mutex<Vec<PluginView>>,
  pub(crate) artifacts: Mutex<Vec<LoaderArtifactView>>,
  pub(crate) registry: Mutex<PluginRegistry>,
  pub(crate) loader_diagnostics: Mutex<Vec<Diagnostic>>,
  pub(crate) operations: Mutex<std::collections::BTreeMap<String, OperationRecord>>,
  pub(crate) busy: AtomicBool,
  pub(crate) next_operation: AtomicU64,
}

/// The headless plugin manager.
#[derive(Clone)]
pub struct Manager {
  pub(crate) inner: Arc<Inner>,
}

impl Manager {
  /// Open a manager, recovering an interrupted journal if present.
  ///
  /// Opening takes the cross-manager state lock, so a second manager reports
  /// [`ManagerError::Busy`] while another manager runs or waits on an
  /// operation.
  pub fn open(config: ManagerConfig) -> Result<Self, ManagerError> {
    let ManagerConfig {
      root,
      host,
      trust,
      sources,
      config: config_setup,
      builtins,
      kernel,
      events,
    } = config;
    fs::create_dir_all(&root).map_err(io_error)?;
    let store = PackageStore::open(root.join("packages"))?;
    let _lock = StateLock::acquire(&root)?;
    let mut startup: Vec<Diagnostic> = Vec::new();
    let recovered = read_journal(&root)?;
    let state = match &recovered {
      Some(journal) => {
        // A journaled operation may have been interrupted mid-write. The
        // backup holds the state it started from; restore it and record the
        // recovery. A missing or damaged backup needs an operator.
        let mut restored = state::load_backup_state(&root)?;
        restored.revision += 1;
        restored.history.push(recovery_entry(journal));
        trim_history(&mut restored.history);
        write_state_only(&root, &restored)?;
        remove_journal(&root)?;
        restored
      }
      None => load_state(&root)?,
    };
    let installed = store.installed()?;
    let mut loader = Loader::new(LoaderConfig {
      host: Arc::clone(&host),
      kernel,
      builtins,
    });
    for (id, version) in &state.selected {
      let record = installed.iter().find(|record| {
        record.manifest.id == *id && record.manifest.version.to_string() == *version
      });
      let Some(record) = record else {
        startup.push(manager_diagnostic(
          codes::NOT_INSTALLED,
          format!("selected package `{id}` {version} is not installed"),
          None,
        ));
        continue;
      };
      if !record.report.allowed {
        startup.push(manager_diagnostic(
          codes::POLICY_DENIED,
          format!("installed record for `{id}` {version} is not verified"),
          None,
        ));
        continue;
      }
      if let Err(error) = record.manifest.abi.validate() {
        startup.push(manager_diagnostic(
          codes::ABI_MISMATCH,
          format!("{id} {version}: {error}"),
          None,
        ));
        continue;
      }
      for diagnostic in loader.register_dynamic_artifact(registration_for(record, &store)) {
        startup.push(manager_diagnostic(
          &diagnostic.code,
          diagnostic.message,
          diagnostic.plugin_id,
        ));
      }
    }
    for (plugin_id, provider) in &state.choices {
      let Ok(plugin_id) = PluginId::parse(plugin_id) else {
        startup.push(manager_diagnostic(
          codes::CORRUPT_STATE,
          format!("persisted provider choice names invalid plugin `{plugin_id}`"),
          None,
        ));
        continue;
      };
      loader.set_choice(&plugin_id, Some(provider.clone()));
    }
    for (plugin_id, enabled) in &state.enabled {
      let Ok(plugin_id) = PluginId::parse(plugin_id) else {
        startup.push(manager_diagnostic(
          codes::CORRUPT_STATE,
          format!("persisted enablement names invalid plugin `{plugin_id}`"),
          None,
        ));
        continue;
      };
      loader.set_enabled(&plugin_id, *enabled);
    }
    let mut applied = None;
    let mut applied_hash = None;
    let mut saved_hash = None;
    if let Some(setup) = &config_setup {
      // The loader registry only knows schemas for resolved providers; add the
      // selected installed manifests so composition matches a later reconcile.
      let registry = compose_registry(&loader.registry(), &installed, &state.selected);
      let candidate = setup
        .format
        .compose(&setup.roots, &registry)
        .map_err(config_error)?;
      let applied_configuration = AppliedConfiguration::from_composition(
        candidate.composition().clone(),
        setup.roots.clone(),
      );
      applied_hash = Some(applied_configuration.semantic_hash);
      saved_hash = applied_hash;
      applied = Some(applied_configuration);
    }
    let inputs = configuration_inputs(applied.as_ref());
    let _report = loader.reconcile(&inputs);
    let views = loader.plugin_views();
    let artifacts = loader.artifacts();
    let registry = loader.registry();
    let loader_diagnostics = loader_diagnostics(&loader.diagnostics());
    let configuration = ConfigurationState::new(applied, applied_hash, saved_hash);
    let inner = Arc::new(Inner {
      root,
      host,
      trust,
      sources,
      config: config_setup,
      events,
      store,
      loader: Mutex::new(Some(loader)),
      state: Mutex::new(state),
      configuration: Mutex::new(configuration),
      startup: Mutex::new(startup),
      views: Mutex::new(views),
      artifacts: Mutex::new(artifacts),
      registry: Mutex::new(registry),
      loader_diagnostics: Mutex::new(loader_diagnostics),
      operations: Mutex::new(std::collections::BTreeMap::new()),
      busy: AtomicBool::new(false),
      next_operation: AtomicU64::new(1),
    });
    drop(_lock);
    if let Some(journal) = recovered {
      inner.emit(&Event {
        code: "recovered".to_owned(),
        id: journal.target.clone(),
        version: None,
        message: format!(
          "recovered interrupted {} for {}",
          journal.operation, journal.target
        ),
      });
    }
    Ok(Self { inner })
  }

  /// The immutable package store.
  pub fn store(&self) -> &PackageStore {
    &self.inner.store
  }

  /// The artifact host.
  pub fn host(&self) -> &Arc<ArtifactHost> {
    &self.inner.host
  }

  /// Current durable state revision.
  pub fn revision(&self) -> u64 {
    self
      .inner
      .state
      .lock()
      .expect("manager state lock")
      .revision
  }

  /// Read-only plugin views, in plugin-ID order.
  ///
  /// The returned view may lag the loader while a provider callback runs; it
  /// never blocks on that callback.
  pub fn plugin_views(&self) -> Vec<PluginView> {
    self.inner.refresh_views();
    self.inner.views.lock().expect("manager views lock").clone()
  }

  /// One plugin view, when the plugin is known.
  pub fn plugin_view(&self, plugin_id: &PluginId) -> Option<PluginView> {
    self
      .plugin_views()
      .into_iter()
      .find(|view| &view.plugin_id == plugin_id)
  }

  /// Read-only loader artifact views, in artifact-ID order.
  pub fn artifact_views(&self) -> Vec<ArtifactView> {
    self.inner.refresh_views();
    self
      .inner
      .artifacts
      .lock()
      .expect("manager artifacts lock")
      .clone()
  }

  /// Provider candidates for one plugin ID, in deterministic order.
  pub fn provider_candidates(&self, plugin_id: &PluginId) -> Vec<ProviderCandidate> {
    self
      .plugin_view(plugin_id)
      .map(|view| view.candidates)
      .unwrap_or_default()
  }

  /// The configuration schema for one plugin ID, when a provider declares one.
  pub fn plugin_schema(&self, plugin_id: &PluginId) -> Option<PluginSchema> {
    self.inner.refresh_views();
    self
      .plugin_view(plugin_id)
      .and_then(|view| view.schema)
      .or_else(|| {
        self
          .inner
          .registry
          .lock()
          .expect("manager registry lock")
          .schema(plugin_id)
          .cloned()
      })
  }

  /// Installed packages with selection and verification data.
  pub fn package_views(&self) -> Result<Vec<PackageView>, ManagerError> {
    self.inner.refresh_state_if_idle();
    let state = self.inner.state.lock().expect("manager state lock").clone();
    let installed = self.inner.store.installed()?;
    let mut views = Vec::with_capacity(installed.len());
    for record in &installed {
      let version = record.manifest.version.to_string();
      views.push(PackageView {
        id: record.manifest.id.clone(),
        version: version.clone(),
        selected: state.selected.get(&record.manifest.id) == Some(&version),
        previous: state.previous.get(&record.manifest.id) == Some(&version),
        source: record.source.clone(),
        signature: record.report.signature.clone(),
        signer: record.report.signer.clone(),
        key_id: record.report.key_id.clone(),
        manifest_digest: record.manifest_digest.clone(),
        payload_digest: record.report.payload_digest.clone(),
        allowed: record.report.allowed,
        payload_path: self.inner.store.payload_path(
          &helpers::artifact_id(&record.manifest.id)?,
          &record.manifest.version,
        ),
        plugins: record
          .manifest
          .plugins
          .iter()
          .map(|plugin| plugin.id.clone())
          .collect(),
        dependencies: record.manifest.dependencies.clone(),
        conflicts: record.manifest.conflicts.clone(),
      });
    }
    Ok(views)
  }

  /// Declaration chains of the applied configuration.
  pub fn declaration_chains(&self) -> Vec<DeclarationChain> {
    self
      .inner
      .configuration
      .lock()
      .expect("manager configuration lock")
      .applied
      .as_ref()
      .map(|applied| applied.composition.declaration_chains().to_vec())
      .unwrap_or_default()
  }

  /// Loader and configuration diagnostics.
  pub fn diagnostics(&self) -> Vec<Diagnostic> {
    let mut diagnostics = self
      .inner
      .loader_diagnostics
      .lock()
      .expect("manager diagnostics lock")
      .clone();
    if let Some(applied) = &self
      .inner
      .configuration
      .lock()
      .expect("manager configuration lock")
      .applied
    {
      diagnostics.extend(applied.diagnostics.iter().cloned());
    }
    diagnostics.extend(
      self
        .inner
        .startup
        .lock()
        .expect("manager startup lock")
        .iter()
        .cloned(),
    );
    diagnostics
  }

  /// Durable operation history, oldest first.
  pub fn history(&self) -> Vec<HistoryEntry> {
    self.inner.refresh_state_if_idle();
    self
      .inner
      .state
      .lock()
      .expect("manager state lock")
      .history
      .clone()
  }

  /// The most recent `limit` durable history entries, oldest first.
  pub fn history_page(&self, limit: usize) -> Vec<HistoryEntry> {
    let history = self.history();
    let skip = history.len().saturating_sub(limit);
    history.into_iter().skip(skip).collect()
  }

  /// The applied configuration view. Effective values are masked.
  pub fn configuration_view(&self) -> ConfigurationView {
    let configuration = self
      .inner
      .configuration
      .lock()
      .expect("manager configuration lock")
      .clone();
    match &configuration.applied {
      Some(applied) => ConfigurationView {
        roots: applied.roots.clone(),
        files: applied
          .composition
          .source_set()
          .files
          .iter()
          .map(|file| file.path.clone())
          .collect(),
        source_set_hash: applied.source_set_hash,
        semantic_hash: applied.semantic_hash,
        declaration_chains: applied.composition.declaration_chains().to_vec(),
        diagnostics: applied.diagnostics.clone(),
        missing_plugins: applied.composition.missing_plugins().to_vec(),
        effective: applied.effective_masked(),
        applied_hash: configuration.applied_hash,
        saved_hash: configuration.saved_hash,
        unsaved: configuration.unsaved,
      },
      None => ConfigurationView {
        roots: Vec::new(),
        files: Vec::new(),
        source_set_hash: empty_hash(),
        semantic_hash: empty_hash(),
        declaration_chains: Vec::new(),
        diagnostics: Vec::new(),
        missing_plugins: Vec::new(),
        effective: std::collections::BTreeMap::new(),
        applied_hash: configuration.applied_hash,
        saved_hash: configuration.saved_hash,
        unsaved: configuration.unsaved,
      },
    }
  }

  /// Applied and saved configuration hashes.
  pub fn configuration_status(&self) -> ConfigurationStatus {
    let configuration = self
      .inner
      .configuration
      .lock()
      .expect("manager configuration lock");
    ConfigurationStatus {
      applied_hash: configuration.applied_hash,
      saved_hash: configuration.saved_hash,
      unsaved: configuration.unsaved,
    }
  }

  /// Compose the configured root files into an editable candidate.
  pub fn compose_configuration(&self) -> Result<Configuration, ManagerError> {
    let Some(setup) = &self.inner.config else {
      return Err(ManagerError::InvalidRequest(
        "no configuration format is configured".into(),
      ));
    };
    let base = self
      .inner
      .registry
      .lock()
      .expect("manager registry lock")
      .clone();
    let installed = self.inner.store.installed()?;
    let selected = self
      .inner
      .state
      .lock()
      .expect("manager state lock")
      .selected
      .clone();
    let registry = compose_registry(&base, &installed, &selected);
    let candidate = setup
      .format
      .compose(&setup.roots, &registry)
      .map_err(|error| ManagerError::Config(error.to_string()))?;
    Ok(Configuration::new(candidate))
  }

  /// Validate a composed configuration against the registry. No side effects.
  pub fn validate_configuration(&self, configuration: &Configuration) -> Vec<Diagnostic> {
    configuration.validate()
  }
}

impl Inner {
  /// Emit one event, isolating a panicking sink.
  pub(crate) fn emit(&self, event: &Event) {
    if let Some(sink) = &self.events {
      let _ = catch_unwind(AssertUnwindSafe(|| sink.emit(event)));
    }
  }

  pub(crate) fn emit_all(&self, events: &[Event]) {
    for event in events {
      self.emit(event);
    }
  }

  /// Cached plugin views, refreshed from the loader when it is not busy.
  pub(crate) fn current_views(&self) -> Vec<PluginView> {
    self.refresh_views();
    self.views.lock().expect("manager views lock").clone()
  }

  /// Cached artifact views, refreshed from the loader when it is not busy.
  pub(crate) fn current_artifact_views(&self) -> Vec<LoaderArtifactView> {
    self.refresh_views();
    self
      .artifacts
      .lock()
      .expect("manager artifacts lock")
      .clone()
  }

  /// Refresh cached views from the loader when it is present.
  ///
  /// While an operation has the loader out for a provider callback, the
  /// cached snapshots are returned unchanged; a view never blocks on a
  /// provider callback.
  pub(crate) fn refresh_views(&self) {
    let Ok(slot) = self.loader.try_lock() else {
      return;
    };
    let Some(loader) = slot.as_ref() else {
      return;
    };
    self.cache_loader(loader);
  }

  /// Update cached views after a loader mutation.
  pub(crate) fn cache_loader(&self, loader: &Loader) {
    *self.views.lock().expect("manager views lock") = loader.plugin_views();
    *self.artifacts.lock().expect("manager artifacts lock") = loader.artifacts();
    *self.registry.lock().expect("manager registry lock") = loader.registry();
    *self
      .loader_diagnostics
      .lock()
      .expect("manager diagnostics lock") = loader_diagnostics(&loader.diagnostics());
  }

  /// Refresh in-memory state from disk when no operation holds the state lock.
  pub(crate) fn refresh_state_if_idle(&self) {
    let Ok(_lock) = StateLock::acquire(&self.root) else {
      return;
    };
    if let Ok(state) = load_state(&self.root) {
      *self.state.lock().expect("manager state lock") = state;
    }
  }

  /// Run `run` with the loader taken out of its slot.
  ///
  /// No in-memory manager lock is held while `run` executes, so a provider
  /// callback invoked through the loader may reenter the manager: a mutation
  /// observes the busy flag or the state lock, and views read the cached
  /// snapshots. A call while the loader is already out reports `Busy`. The
  /// loader is restored on success and on panic.
  pub(crate) fn with_loader<T>(
    &self,
    run: impl FnOnce(&mut Loader) -> T,
  ) -> Result<T, ManagerError> {
    let mut loader = self.take_loader()?;
    let outcome = catch_unwind(AssertUnwindSafe(|| run(&mut loader)));
    *self.loader.lock().expect("manager loader slot lock") = Some(loader);
    match outcome {
      Ok(value) => Ok(value),
      Err(payload) => std::panic::resume_unwind(payload),
    }
  }

  /// Take the loader out of its slot; a call while it is out reports `Busy`.
  fn take_loader(&self) -> Result<Loader, ManagerError> {
    self
      .loader
      .lock()
      .expect("manager loader slot lock")
      .take()
      .ok_or(ManagerError::Busy)
  }
}

/// Build a dynamic registration for an installed record.
pub(crate) fn registration_for(
  record: &InstalledPackage,
  store: &PackageStore,
) -> DynamicArtifactRegistration {
  let payload_path = store.payload_path(
    &fibrae_abi::ArtifactId::new(record.manifest.id.clone())
      .expect("installed artifact ID is valid"),
    &record.manifest.version,
  );
  DynamicArtifactRegistration {
    manifest: record.manifest.clone(),
    payload_path: payload_path.clone(),
    source: ArtifactSource {
      path: Some(payload_path),
      digest: Some(record.report.payload_digest.clone()),
      user_authorized: true,
    },
  }
}

/// Build a manager diagnostic without a file or span.
pub(crate) fn manager_diagnostic(
  code: &str,
  message: String,
  plugin_id: Option<PluginId>,
) -> Diagnostic {
  Diagnostic {
    code: code.to_owned(),
    message,
    file: None,
    span: None,
    path: fibrae_config::ConfigPath::empty(),
    plugin_id,
    severity: fibrae_config::Severity::Error,
  }
}

pub(crate) fn config_error(error: ConfigError) -> ManagerError {
  ManagerError::Config(error.to_string())
}

pub(crate) fn io_error(error: std::io::Error) -> ManagerError {
  ManagerError::Io(error.to_string())
}

/// Verify one package directory and return the report and local package.
pub(crate) fn verify_package(
  directory: &std::path::Path,
  trust: &PackageTrustPolicy,
) -> Result<(LocalPackage, VerificationReport), ManagerError> {
  let local = read_local_package(directory)?;
  let report = verify_local_package(&local, trust)?;
  Ok((local, report))
}

/// Verify a package directory whose manifest must match a planned manifest.
pub(crate) fn verify_planned_package(
  directory: &std::path::Path,
  trust: &PackageTrustPolicy,
  planned: &fibrae_distribution::Manifest,
) -> Result<(LocalPackage, VerificationReport), ManagerError> {
  let (local, report) = verify_package(directory, trust)?;
  if &local.manifest != planned {
    return Err(ManagerError::Stale);
  }
  Ok((local, report))
}

/// Validate an installed record before it is selected for loading.
pub(crate) fn validate_installed(record: &InstalledPackage) -> Result<(), ManagerError> {
  if !record.report.allowed {
    return Err(ManagerError::PolicyDenied(format!(
      "installed record for {} {} is not verified",
      record.manifest.id, record.manifest.version
    )));
  }
  record
    .manifest
    .abi
    .validate()
    .map_err(|error| ManagerError::AbiMismatch(error.to_string()))?;
  Ok(())
}

/// Validate a source package before it is installed or loaded.
pub(crate) fn validate_source_package(
  manifest: &fibrae_distribution::Manifest,
  report: &VerificationReport,
) -> Result<(), ManagerError> {
  manifest
    .abi
    .validate()
    .map_err(|error| ManagerError::AbiMismatch(error.to_string()))?;
  if !report.allowed() {
    return Err(ManagerError::PolicyDenied(report.reasons.join("; ")));
  }
  Ok(())
}
