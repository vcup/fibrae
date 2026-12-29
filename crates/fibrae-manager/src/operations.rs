//! Operation execution, polling, configuration apply/save, and preview.
//!
//! `execute` validates a request, journals it, applies the package and loader
//! changes synchronously, commits durable state, and returns an operation
//! handle. Provider reloads and code-handle waits may continue; `poll`
//! advances them until the operation completes.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use fibrae_config::{Diagnostic, Hash, PluginId};
use fibrae_distribution::InstalledPackage;
use fibrae_loader::{
  EffectiveConfigurations, Loader, LoaderArtifactView, PluginAction, PluginOutcome, PluginStatus,
  PluginView, ProviderId, ProviderSource,
};
use semver::Version;

use crate::config::{
  AppliedConfiguration, Configuration, ConfigurationState, empty_hash, has_global_error,
};
use crate::errors::{ManagerError, codes};
use crate::helpers::{
  artifact_id, compose_registry, compute_fingerprint, configuration_inputs, loader_diagnostics,
  plugin_changes,
};
use crate::intent::{Intent, IntentContext, IntentKind, prepare_intent};
use crate::state::{
  Journal, State, StateLock, load_state, remove_journal, trim_history, write_backup, write_journal,
  write_state,
};
use crate::types::{
  ArtifactChange, ChangeAction, ConfigurationImpact, Event, Fingerprint, HistoryEntry,
  OperationOutcome, OperationResult, OperationState, PackageChange, PreviewSummary, Request,
};
use crate::{
  Inner, Manager, registration_for, validate_installed, validate_source_package,
  verify_planned_package,
};

/// Deferred work an operation handle still has to advance.
#[derive(Clone, Debug)]
pub(crate) enum PendingWork {
  /// Nothing is pending; the operation is complete.
  None,
  /// Provider reloads are in progress.
  Reload(Box<ReloadWork>),
  /// Code handles or a reload still block removal of artifact files.
  Uninstall(Box<UninstallWork>),
}

/// Deferred reload work.
#[derive(Clone, Debug)]
pub(crate) struct ReloadWork {
  /// Plugins whose reloads belong to this operation.
  pub(crate) plugin_ids: Vec<PluginId>,
  /// Applied configuration to restore when a deferred reload fails.
  pub(crate) revert: Option<ConfigRevert>,
}

/// Deferred uninstall work.
#[derive(Clone, Debug)]
pub(crate) struct UninstallWork {
  /// Artifact IDs to remove, leaves first.
  pub(crate) targets: Vec<String>,
  /// Installed versions to remove once code handles drain.
  pub(crate) versions: Vec<(String, Version)>,
  /// Changes reported when the removal completes.
  pub(crate) artifact_changes: Vec<ArtifactChange>,
  /// Changes reported when the removal completes.
  pub(crate) package_changes: Vec<PackageChange>,
  /// Applied configuration to restore when a deferred uninstall fails.
  pub(crate) revert: Option<ConfigRevert>,
}

/// The result of reconciling a configuration candidate against the loader.
struct ConfigAttempt {
  succeeded: bool,
  outcomes: Vec<PluginOutcome>,
  diagnostics: Vec<Diagnostic>,
  pending: Option<PendingWork>,
  revert: Option<ConfigRevert>,
  restart_required: bool,
  recovery_required: bool,
}

/// Applied configuration saved so a failed deferred reload can restore it.
#[derive(Clone, Debug)]
pub(crate) struct ConfigRevert {
  pub(crate) configuration: ConfigurationState,
}

/// One operation record shared by the manager and its handle.
pub(crate) struct OperationRecord {
  pub(crate) state: OperationState,
  pub(crate) result: OperationResult,
  pub(crate) pending: PendingWork,
  pub(crate) lock: Option<StateLock>,
  pub(crate) operation: String,
  pub(crate) target: String,
  pub(crate) entry: HistoryEntry,
  pub(crate) events: Vec<Event>,
  pub(crate) target_state: State,
  pub(crate) previous_state: State,
  /// Whether a failure restores the previous durable state instead of the
  /// target state.
  pub(crate) revert_on_failure: bool,
}

/// A handle to one executed operation.
///
/// `state()` reports whether provider reloads or code-handle waits are still
/// pending. `poll()` advances those observations without imposing a timeout.
/// Dropping an in-progress handle releases the manager lock but leaves the
/// deferred work incomplete; a later operation reconciles the runtime.
pub struct OperationHandle {
  inner: Arc<Inner>,
  id: String,
  completed: std::sync::atomic::AtomicBool,
  last: Mutex<OperationResult>,
}

impl std::fmt::Debug for OperationHandle {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter
      .debug_struct("OperationHandle")
      .field("id", &self.id)
      .field("state", &self.state())
      .finish()
  }
}

impl OperationHandle {
  pub(crate) fn new(
    inner: Arc<Inner>,
    id: String,
    result: OperationResult,
    completed: bool,
  ) -> Self {
    Self {
      inner,
      id,
      completed: std::sync::atomic::AtomicBool::new(completed),
      last: Mutex::new(result),
    }
  }

  /// Stable operation identity for this handle.
  pub fn id(&self) -> &str {
    &self.id
  }

  /// Whether the operation still has pending reloads or waits.
  pub fn state(&self) -> OperationState {
    if self.completed.load(Ordering::SeqCst) {
      OperationState::Completed
    } else {
      OperationState::InProgress
    }
  }

  /// Advance pending reloads and waits, returning the current result.
  ///
  /// Polling a completed operation is idempotent and returns its final
  /// result.
  pub fn poll(&self) -> Result<OperationResult, ManagerError> {
    let result = self.inner.poll_operation(&self.id)?;
    *self.last.lock().expect("operation result lock") = result.clone();
    let completed = self
      .inner
      .operations
      .lock()
      .expect("manager operations lock")
      .get(&self.id)
      .is_some_and(|record| record.state == OperationState::Completed);
    if completed {
      self.completed.store(true, Ordering::SeqCst);
    }
    Ok(result)
  }

  /// The most recent result snapshot for this operation.
  ///
  /// While the operation is in progress the snapshot reflects the synchronous
  /// phase and carries no history entry yet.
  pub fn result(&self) -> OperationResult {
    self.last.lock().expect("operation result lock").clone()
  }
}

impl Drop for OperationHandle {
  fn drop(&mut self) {
    if self.completed.load(Ordering::SeqCst) {
      return;
    }
    let mut operations = self
      .inner
      .operations
      .lock()
      .expect("manager operations lock");
    if let Some(record) = operations.get_mut(&self.id)
      && record.state == OperationState::InProgress
    {
      record.lock = None;
      self.inner.busy.store(false, Ordering::SeqCst);
    }
  }
}

impl Manager {
  /// Read-only summary of what a request would do.
  ///
  /// The preview reads durable state, scans sources, and verifies packages; it
  /// never mutates state, installs files, or loads code. It returns the
  /// transient fingerprint that [`Manager::execute`] accepts.
  pub fn preview(&self, request: &Request) -> Result<PreviewSummary, ManagerError> {
    self.inner.preview(request)
  }

  /// Execute a request directly.
  ///
  /// Validation and the first load happen synchronously. Provider reloads and
  /// uninstall waits may continue in the returned handle. Passing a
  /// fingerprint from [`Manager::preview`] rejects the request with
  /// [`ManagerError::Stale`] when durable state changed since the preview.
  pub fn execute(
    &self,
    request: Request,
    fingerprint: Option<Fingerprint>,
  ) -> Result<OperationHandle, ManagerError> {
    Arc::clone(&self.inner).execute(request, fingerprint)
  }

  /// Validate and apply a composed configuration candidate.
  pub fn apply_configuration(
    &self,
    configuration: &Configuration,
  ) -> Result<OperationHandle, ManagerError> {
    Arc::clone(&self.inner).apply_configuration(configuration)
  }

  /// Save a candidate that was applied through [`Manager::apply_configuration`].
  ///
  /// A candidate that does not match the applied configuration is refused. A
  /// save failure leaves the applied runtime in place and reports `unsaved`.
  pub fn save_configuration(
    &mut self,
    configuration: &mut Configuration,
  ) -> Result<(), ManagerError> {
    self.inner.save_configuration(configuration)
  }
}

/// A successful or failed application before durable commit.
struct Applied {
  state: State,
  succeeded: bool,
  error_code: Option<String>,
  history_version: Option<String>,
  history_signer: Option<String>,
  history_payload_digest: Option<String>,
  artifact_changes: Vec<ArtifactChange>,
  package_changes: Vec<PackageChange>,
  plugin_changes: Vec<crate::types::PluginChange>,
  plugin_outcomes: Vec<PluginOutcome>,
  warnings: Vec<String>,
  diagnostics: Vec<Diagnostic>,
  restart_required: bool,
  recovery_required: bool,
  events: Vec<Event>,
  pending: PendingWork,
}

impl Inner {
  /// Preview one request without side effects.
  pub(crate) fn preview(&self, request: &Request) -> Result<PreviewSummary, ManagerError> {
    // A preview reads durable state under the state lock. A held lock means
    // another manager is mid-operation; the journal of an abandoned operation
    // is replaced by the next execute and recovered at the next open.
    let _lock = StateLock::acquire(&self.root)?;
    let state = load_state(&self.root)?;
    *self.state.lock().expect("manager state lock") = state.clone();
    let installed = self.store.installed()?;
    let candidates = self.sources.scan()?;
    let views = self.current_views();
    let intent = {
      let context = IntentContext {
        state: &state,
        installed: &installed,
        candidates: &candidates,
        views: &views,
        trust: &self.trust,
      };
      prepare_intent(&context, request)?
    };
    let fingerprint = Fingerprint::new(compute_fingerprint(&state, self.applied_hash()));
    let configuration = self.configuration_impact(&intent.affected_plugins);
    Ok(PreviewSummary {
      revision: state.revision,
      fingerprint,
      artifacts: intent.artifacts,
      packages: intent.packages,
      providers: intent.providers,
      configuration,
      warnings: intent.warnings,
    })
  }

  /// Execute one request directly.
  pub(crate) fn execute(
    self: &Arc<Self>,
    request: Request,
    fingerprint: Option<Fingerprint>,
  ) -> Result<OperationHandle, ManagerError> {
    if self
      .busy
      .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
      .is_err()
    {
      return Err(ManagerError::Busy);
    }
    let outcome = self.execute_inner(&request, fingerprint);
    if outcome.is_err() {
      self.busy.store(false, Ordering::SeqCst);
    }
    outcome
  }

  fn execute_inner(
    self: &Arc<Self>,
    request: &Request,
    fingerprint: Option<Fingerprint>,
  ) -> Result<OperationHandle, ManagerError> {
    let lock = StateLock::acquire(&self.root)?;
    let previous_state = load_state(&self.root)?;
    *self.state.lock().expect("manager state lock") = previous_state.clone();
    let current = Fingerprint::new(compute_fingerprint(&previous_state, self.applied_hash()));
    if let Some(expected) = &fingerprint
      && expected != &current
    {
      return Err(ManagerError::Stale);
    }
    let installed = self.store.installed()?;
    let candidates = self.sources.scan()?;
    let views = self.current_views();
    let artifacts = self.current_artifact_views();
    let intent = {
      let context = IntentContext {
        state: &previous_state,
        installed: &installed,
        candidates: &candidates,
        views: &views,
        trust: &self.trust,
      };
      prepare_intent(&context, request)?
    };
    validate_plan(&intent)?;
    self.prevalidate_registration(&intent, &installed, &views)?;
    write_backup(&self.root, &previous_state)?;
    write_journal(
      &self.root,
      &Journal {
        operation: intent.operation.to_owned(),
        target: intent.target.clone(),
      },
    )?;
    let applied = self.apply_plan(&intent, &previous_state, &installed, &views, &artifacts);
    match applied {
      Ok(applied) => self.finish_execute(intent, applied, previous_state, lock),
      Err(error) => {
        let _ = self.restore_runtime(&previous_state, &installed);
        let _ = remove_journal(&self.root);
        Err(error)
      }
    }
  }

  fn finish_execute(
    self: &Arc<Self>,
    intent: Intent,
    applied: Applied,
    previous_state: State,
    lock: StateLock,
  ) -> Result<OperationHandle, ManagerError> {
    let mut state = applied.state;
    let entry = HistoryEntry {
      operation: intent.operation.to_owned(),
      id: intent.target.clone(),
      version: applied.history_version.clone(),
      succeeded: applied.succeeded,
      error_code: applied.error_code.clone(),
      signer: applied.history_signer.clone(),
      payload_digest: applied.history_payload_digest.clone(),
    };
    let deferred = !matches!(applied.pending, PendingWork::None);
    // A deferred operation commits durable state only when its reloads and
    // waits finish, so a failure never leaves a half-applied selection.
    let revision = if deferred {
      previous_state.revision
    } else {
      previous_state.revision + 1
    };
    let result = OperationResult {
      operation: intent.operation.to_owned(),
      revision,
      outcome: if applied.succeeded {
        OperationOutcome::Applied
      } else {
        OperationOutcome::Failed
      },
      artifact_changes: applied.artifact_changes,
      package_changes: applied.package_changes,
      plugin_changes: applied.plugin_changes,
      plugin_outcomes: applied.plugin_outcomes,
      warnings: applied.warnings,
      diagnostics: applied.diagnostics,
      history: if deferred {
        Vec::new()
      } else {
        vec![entry.clone()]
      },
      restart_required: applied.restart_required,
      recovery_required: applied.recovery_required,
    };
    let id = format!("op-{}", self.next_operation.fetch_add(1, Ordering::SeqCst));
    let events = applied.events;
    if deferred {
      let record = OperationRecord {
        state: OperationState::InProgress,
        result: result.clone(),
        pending: applied.pending,
        lock: Some(lock),
        operation: intent.operation.to_owned(),
        target: intent.target.clone(),
        entry,
        events,
        target_state: state,
        previous_state,
        revert_on_failure: true,
      };
      self
        .operations
        .lock()
        .expect("manager operations lock")
        .insert(id.clone(), record);
      return Ok(OperationHandle::new(Arc::clone(self), id, result, false));
    }
    state.revision = previous_state.revision + 1;
    state.history.push(entry.clone());
    trim_history(&mut state.history);
    write_state(&self.root, &state)?;
    remove_journal(&self.root)?;
    *self.state.lock().expect("manager state lock") = state.clone();
    self.busy.store(false, Ordering::SeqCst);
    drop(lock);
    self.emit_all(&events);
    let mut result = result;
    result.revision = state.revision;
    result.history = vec![entry.clone()];
    let record = OperationRecord {
      state: OperationState::Completed,
      result: result.clone(),
      pending: PendingWork::None,
      lock: None,
      operation: intent.operation.to_owned(),
      target: intent.target.clone(),
      entry,
      events: Vec::new(),
      target_state: state,
      previous_state,
      revert_on_failure: false,
    };
    self
      .operations
      .lock()
      .expect("manager operations lock")
      .insert(id.clone(), record);
    Ok(OperationHandle::new(Arc::clone(self), id, result, true))
  }

  /// Validate a configuration candidate and apply it.
  pub(crate) fn apply_configuration(
    self: &Arc<Self>,
    configuration: &Configuration,
  ) -> Result<OperationHandle, ManagerError> {
    if self
      .busy
      .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
      .is_err()
    {
      return Err(ManagerError::Busy);
    }
    let outcome = self.apply_configuration_inner(configuration);
    if outcome.is_err() {
      self.busy.store(false, Ordering::SeqCst);
    }
    outcome
  }

  fn apply_configuration_inner(
    self: &Arc<Self>,
    configuration: &Configuration,
  ) -> Result<OperationHandle, ManagerError> {
    let lock = StateLock::acquire(&self.root)?;
    let previous_state = load_state(&self.root)?;
    *self.state.lock().expect("manager state lock") = previous_state.clone();
    let composition = configuration.composition().clone();
    let roots = configuration.roots().to_vec();
    if has_global_error(&composition) {
      let message = composition
        .diagnostics()
        .iter()
        .find(|diagnostic| {
          diagnostic.severity == fibrae_config::Severity::Error && diagnostic.plugin_id.is_none()
        })
        .map(|diagnostic| diagnostic.message.clone())
        .unwrap_or_else(|| "configuration has an error diagnostic".to_owned());
      return Err(ManagerError::Config(message));
    }
    let new_applied = AppliedConfiguration::from_composition(composition, roots);
    let previous_configuration = self
      .configuration
      .lock()
      .expect("manager configuration lock")
      .clone();
    write_backup(&self.root, &previous_state)?;
    write_journal(
      &self.root,
      &Journal {
        operation: "configure".to_owned(),
        target: String::new(),
      },
    )?;
    let mut warnings: Vec<String> = Vec::new();
    let outcome = self.apply_configuration_plan(
      &new_applied,
      &previous_state,
      &previous_configuration,
      &mut warnings,
    );
    let ConfigAttempt {
      succeeded,
      outcomes: plugin_outcomes,
      diagnostics,
      pending,
      revert,
      restart_required,
      recovery_required,
    } = match outcome {
      Ok(outcome) => outcome,
      Err(error) => {
        *self
          .configuration
          .lock()
          .expect("manager configuration lock") = previous_configuration;
        let _ = self.restore_runtime(&previous_state, &[]);
        let _ = remove_journal(&self.root);
        return Err(error);
      }
    };
    let error_code = if succeeded {
      None
    } else {
      let config_errors = new_applied
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == fibrae_config::Severity::Error)
        .count();
      Some(if config_errors > 0 {
        codes::CONFIG.to_owned()
      } else {
        plugin_outcomes
          .iter()
          .find(|outcome| !outcome_ok(outcome))
          .map(outcome_error_code)
          .unwrap_or_else(|| codes::CONFIG.to_owned())
      })
    };
    let mut applied = Applied {
      state: previous_state.clone(),
      succeeded,
      error_code,
      history_version: None,
      history_signer: None,
      history_payload_digest: None,
      artifact_changes: Vec::new(),
      package_changes: Vec::new(),
      plugin_changes: Vec::new(),
      plugin_outcomes,
      warnings,
      diagnostics,
      restart_required,
      recovery_required,
      events: Vec::new(),
      pending: pending.unwrap_or(PendingWork::None),
    };
    if succeeded {
      let mut configuration = self
        .configuration
        .lock()
        .expect("manager configuration lock");
      let applied_hash = new_applied.semantic_hash;
      configuration.applied_hash = Some(applied_hash);
      configuration.unsaved = configuration.saved_hash != Some(applied_hash);
      configuration.applied = Some(new_applied);
      drop(configuration);
      if let Some(revert) = revert
        && let PendingWork::Reload(work) = &mut applied.pending
      {
        work.revert = Some(revert);
      }
      applied.events.push(Event {
        code: "configured".to_owned(),
        id: String::new(),
        version: None,
        message: "applied configuration".to_owned(),
      });
    }
    let intent = Intent {
      operation: "configure",
      target: String::new(),
      changed: true,
      warnings: Vec::new(),
      artifacts: Vec::new(),
      packages: Vec::new(),
      providers: Vec::new(),
      affected_plugins: Vec::new(),
      artifact_changes: Vec::new(),
      package_changes: Vec::new(),
      history_version: None,
      history_signer: None,
      history_payload_digest: None,
      kind: IntentKind::Configuration,
    };
    self.finish_execute(intent, applied, previous_state, lock)
  }

  fn apply_configuration_plan(
    &self,
    new_applied: &AppliedConfiguration,
    previous_state: &State,
    previous_configuration: &ConfigurationState,
    warnings: &mut Vec<String>,
  ) -> Result<ConfigAttempt, ManagerError> {
    let old_inputs = configuration_inputs(previous_configuration.applied.as_ref());
    let new_inputs = configuration_inputs(Some(new_applied));
    let mut affected: BTreeSet<PluginId> = old_inputs
      .keys()
      .chain(new_inputs.keys())
      .filter(|plugin_id| old_inputs.get(*plugin_id) != new_inputs.get(*plugin_id))
      .cloned()
      .collect();
    for diagnostic in &new_applied.diagnostics {
      if diagnostic.severity == fibrae_config::Severity::Error
        && let Some(plugin_id) = &diagnostic.plugin_id
      {
        affected.insert(plugin_id.clone());
      }
    }
    // Reconcile with the loader out of its slot: no in-memory manager lock is
    // held while provider callbacks run.
    let (report, in_progress) = self.with_loader(|loader| {
      let report = loader.reconcile(&new_inputs);
      let in_progress = loader.in_progress();
      self.cache_loader(loader);
      (report, in_progress)
    })?;
    let outcomes: Vec<PluginOutcome> = report
      .outcomes
      .iter()
      .filter(|outcome| affected.contains(&outcome.plugin_id))
      .cloned()
      .collect();
    let config_errors = new_applied
      .diagnostics
      .iter()
      .any(|diagnostic| diagnostic.severity == fibrae_config::Severity::Error);
    let restart_required = report.restart_required;
    let recovery_required = report.recovery_required;
    let failed = config_errors
      || outcomes.iter().any(|outcome| !outcome_ok(outcome))
      || restart_required
      || recovery_required;
    let mut diagnostics = new_applied.diagnostics.clone();
    diagnostics.extend(loader_diagnostics(&report.diagnostics));
    if failed {
      // Apply failure leaves the old configuration and plugin state in place.
      *self
        .configuration
        .lock()
        .expect("manager configuration lock") = previous_configuration.clone();
      let restore = self.restore_runtime(previous_state, &[]);
      match restore {
        Ok(restore_diagnostics) => diagnostics.extend(restore_diagnostics),
        Err(error) => warnings.push(format!("configuration restore failed: {error}")),
      }
      let _ = in_progress;
      return Ok(ConfigAttempt {
        succeeded: false,
        outcomes,
        diagnostics,
        pending: None,
        revert: None,
        restart_required,
        recovery_required,
      });
    }
    let pending = if in_progress {
      Some(PendingWork::Reload(Box::new(ReloadWork {
        plugin_ids: affected.iter().cloned().collect(),
        revert: None,
      })))
    } else {
      None
    };
    let revert = if in_progress {
      Some(ConfigRevert {
        configuration: previous_configuration.clone(),
      })
    } else {
      None
    };
    Ok(ConfigAttempt {
      succeeded: true,
      outcomes,
      diagnostics,
      pending,
      revert,
      restart_required,
      recovery_required,
    })
  }

  /// Save an applied configuration candidate.
  pub(crate) fn save_configuration(
    &self,
    configuration: &mut Configuration,
  ) -> Result<(), ManagerError> {
    let applied = self
      .configuration
      .lock()
      .expect("manager configuration lock")
      .applied_hash
      .ok_or_else(|| ManagerError::InvalidRequest("no configuration has been applied".into()))?;
    if configuration.semantic_hash() != applied {
      return Err(ManagerError::InvalidRequest(
        "configuration has not been applied".into(),
      ));
    }
    configuration
      .save()
      .map_err(|error| ManagerError::Config(error.to_string()))?;
    let mut configuration_state = self
      .configuration
      .lock()
      .expect("manager configuration lock");
    configuration_state.saved_hash = Some(applied);
    configuration_state.unsaved = configuration_state.applied_hash != Some(applied);
    Ok(())
  }

  /// Advance one in-progress operation.
  pub(crate) fn poll_operation(&self, id: &str) -> Result<OperationResult, ManagerError> {
    let mut record = self
      .operations
      .lock()
      .expect("manager operations lock")
      .remove(id)
      .ok_or_else(|| ManagerError::InvalidRequest(format!("unknown operation `{id}`")))?;
    if record.state == OperationState::Completed {
      let result = record.result.clone();
      self
        .operations
        .lock()
        .expect("manager operations lock")
        .insert(id.to_owned(), record);
      return Ok(result);
    }
    let outcome = self.advance_operation(&mut record);
    self
      .operations
      .lock()
      .expect("manager operations lock")
      .insert(id.to_owned(), record);
    outcome
  }

  fn advance_operation(
    &self,
    record: &mut OperationRecord,
  ) -> Result<OperationResult, ManagerError> {
    let pending = record.pending.clone();
    match pending {
      PendingWork::None => Ok(record.result.clone()),
      PendingWork::Reload(work) => {
        let ReloadWork { plugin_ids, revert } = *work;
        let (report, in_progress) = self.with_loader(|loader| {
          let report = loader.poll();
          let in_progress = loader.in_progress();
          self.cache_loader(loader);
          (report, in_progress)
        })?;
        let mut outcomes: BTreeMap<PluginId, PluginOutcome> = record
          .result
          .plugin_outcomes
          .iter()
          .map(|outcome| (outcome.plugin_id.clone(), outcome.clone()))
          .collect();
        for outcome in &report.outcomes {
          if plugin_ids.contains(&outcome.plugin_id) || outcome.action != PluginAction::Unchanged {
            outcomes.insert(outcome.plugin_id.clone(), outcome.clone());
          }
        }
        record.result.plugin_outcomes = outcomes.into_values().collect();
        record
          .result
          .diagnostics
          .extend(loader_diagnostics(&report.diagnostics));
        record.result.restart_required |= report.restart_required;
        record.result.recovery_required |= report.recovery_required;
        if in_progress {
          return Ok(record.result.clone());
        }
        let failed = record
          .result
          .plugin_outcomes
          .iter()
          .filter(|outcome| plugin_ids.contains(&outcome.plugin_id))
          .any(|outcome| !outcome_ok(outcome));
        if failed {
          if let Some(revert) = revert {
            *self
              .configuration
              .lock()
              .expect("manager configuration lock") = revert.configuration;
          }
          let restore = self.restore_runtime(&record.previous_state, &[]);
          if let Ok(diagnostics) = restore {
            record.result.diagnostics.extend(diagnostics);
          }
          let error_code = record
            .result
            .plugin_outcomes
            .iter()
            .filter(|outcome| plugin_ids.contains(&outcome.plugin_id))
            .find(|outcome| !outcome_ok(outcome))
            .map(outcome_error_code);
          let result = self.complete_record(record, false, error_code)?;
          self.emit_all(&record.events);
          return Ok(result);
        }
        let result = self.complete_record(record, true, None)?;
        self.emit_all(&record.events);
        Ok(result)
      }
      PendingWork::Uninstall(work) => {
        let UninstallWork {
          targets,
          versions,
          artifact_changes,
          package_changes,
          revert,
        } = *work;
        let installed = self.store.installed()?;
        let inputs = self.config_inputs();
        let mut outcomes: BTreeMap<PluginId, PluginOutcome> = record
          .result
          .plugin_outcomes
          .iter()
          .map(|outcome| (outcome.plugin_id.clone(), outcome.clone()))
          .collect();
        let mut diagnostics: Vec<Diagnostic> = Vec::new();
        let mut pending = false;
        let mut release_failed = false;
        let mut warnings: Vec<String> = Vec::new();
        let (in_progress, reconcile) = self.with_loader(|loader| {
          let report = loader.poll();
          for outcome in &report.outcomes {
            outcomes.insert(outcome.plugin_id.clone(), outcome.clone());
          }
          diagnostics.extend(loader_diagnostics(&report.diagnostics));
          for target in &targets {
            let id = artifact_id(target)?;
            let status = loader.remove_dynamic_artifact(&id);
            for outcome in &status.outcomes {
              outcomes.insert(outcome.plugin_id.clone(), outcome.clone());
            }
            diagnostics.extend(loader_diagnostics(&status.diagnostics));
            if status.reloads_in_progress || status.code_handles > 0 {
              pending = true;
            }
            if status.release_failed {
              release_failed = true;
            }
          }
          let in_progress = loader.in_progress();
          let reconcile = loader.reconcile(&inputs);
          for outcome in &reconcile.outcomes {
            outcomes.insert(outcome.plugin_id.clone(), outcome.clone());
          }
          diagnostics.extend(loader_diagnostics(&reconcile.diagnostics));
          if let Some(configuration) = self.recompose_applied(
            loader,
            &installed,
            &record.target_state.selected,
            &mut warnings,
          ) {
            *self
              .configuration
              .lock()
              .expect("manager configuration lock") = configuration;
          }
          self.cache_loader(loader);
          Ok::<_, ManagerError>((in_progress, reconcile))
        })??;
        record.result.plugin_outcomes = outcomes.into_values().collect();
        record.result.diagnostics.extend(diagnostics);
        record.result.warnings.extend(warnings);
        record.result.restart_required |= reconcile.restart_required;
        record.result.recovery_required |= reconcile.recovery_required || release_failed;
        if pending || in_progress {
          return Ok(record.result.clone());
        }
        if release_failed {
          if let Some(revert) = revert {
            *self
              .configuration
              .lock()
              .expect("manager configuration lock") = revert.configuration;
          }
          let result = self.complete_record(record, false, Some(codes::ARTIFACT.to_owned()))?;
          self.emit_all(&record.events);
          return Ok(result);
        }
        let mut removed_events: Vec<Event> = Vec::new();
        for (target, version) in &versions {
          let id = artifact_id(target)?;
          match self.store.remove(&id, version) {
            Ok(()) => {
              removed_events.push(Event {
                code: "removed".to_owned(),
                id: target.clone(),
                version: Some(version.to_string()),
                message: format!("removed {target} {version}"),
              });
            }
            Err(fibrae_distribution::DistributionError::NotInstalled(_)) => {}
            Err(error) => return Err(error.into()),
          }
        }
        record.result.artifact_changes = artifact_changes;
        record.result.package_changes = package_changes;
        record.events = removed_events;
        let result = self.complete_record(record, true, None)?;
        self.emit_all(&record.events);
        Ok(result)
      }
    }
  }

  /// Commit a deferred operation exactly once, at completion. A failed
  /// deferred operation restores the state it started from; a successful one
  /// commits the selection and history its synchronous phase prepared.
  fn complete_record(
    &self,
    record: &mut OperationRecord,
    succeeded: bool,
    error_code: Option<String>,
  ) -> Result<OperationResult, ManagerError> {
    let mut state = if succeeded || !record.revert_on_failure {
      record.target_state.clone()
    } else {
      record.previous_state.clone()
    };
    let entry = if succeeded {
      record.entry.clone()
    } else {
      HistoryEntry {
        operation: record.operation.clone(),
        id: record.target.clone(),
        version: record.entry.version.clone(),
        succeeded: false,
        error_code,
        signer: record.entry.signer.clone(),
        payload_digest: record.entry.payload_digest.clone(),
      }
    };
    if !succeeded {
      // A failed deferred operation reports only what actually happened: the
      // success events recorded before deferral are dropped, and artifact
      // changes are cleared because the selection was not committed. Package
      // changes stay factual: an installed package remains in the store.
      record.events.clear();
      record.result.artifact_changes.clear();
    }
    state.revision = record.previous_state.revision + 1;
    state.history.push(entry.clone());
    trim_history(&mut state.history);
    write_state(&self.root, &state)?;
    remove_journal(&self.root)?;
    *self.state.lock().expect("manager state lock") = state.clone();
    record.state = OperationState::Completed;
    record.result.revision = state.revision;
    record.result.outcome = if succeeded {
      OperationOutcome::Applied
    } else {
      OperationOutcome::Failed
    };
    record.result.history = vec![entry];
    record.pending = PendingWork::None;
    record.lock = None;
    self.busy.store(false, Ordering::SeqCst);
    Ok(record.result.clone())
  }

  /// Recompute the applied configuration from disk against a registry built
  /// from the loader registry plus the selected installed manifests. Returns
  /// `None` when no format is configured or composition fails.
  fn recompose_applied(
    &self,
    loader: &Loader,
    installed: &[InstalledPackage],
    selected: &BTreeMap<String, String>,
    warnings: &mut Vec<String>,
  ) -> Option<ConfigurationState> {
    let setup = self.config.as_ref()?;
    // Unsaved applied edits live only in memory; recomposing from disk would
    // silently discard them.
    if self
      .configuration
      .lock()
      .expect("manager configuration lock")
      .unsaved
    {
      return None;
    }
    let registry = compose_registry(&loader.registry(), installed, selected);
    match setup.format.compose(&setup.roots, &registry) {
      Ok(candidate) => {
        let applied = AppliedConfiguration::from_composition(
          candidate.composition().clone(),
          setup.roots.clone(),
        );
        let hash = applied.semantic_hash;
        Some(ConfigurationState::new(
          Some(applied),
          Some(hash),
          Some(hash),
        ))
      }
      Err(error) => {
        warnings.push(format!("configuration could not be recomposed: {error}"));
        None
      }
    }
  }

  fn config_inputs(&self) -> EffectiveConfigurations {
    let applied = self
      .configuration
      .lock()
      .expect("manager configuration lock")
      .applied
      .clone();
    configuration_inputs(applied.as_ref())
  }

  fn applied_hash(&self) -> Option<Hash> {
    self
      .configuration
      .lock()
      .expect("manager configuration lock")
      .applied_hash
  }

  fn configuration_impact(&self, affected: &[PluginId]) -> ConfigurationImpact {
    let configuration = self
      .configuration
      .lock()
      .expect("manager configuration lock")
      .clone();
    match &configuration.applied {
      Some(applied) => ConfigurationImpact {
        diagnostics: applied.diagnostics.clone(),
        declarations: applied
          .composition
          .declaration_chains()
          .iter()
          .map(|chain| chain.declarations.len())
          .sum(),
        missing_plugins: applied.composition.missing_plugins().to_vec(),
        affected_plugins: affected.to_vec(),
        source_set_hash: applied.source_set_hash,
        semantic_hash: applied.semantic_hash,
      },
      None => ConfigurationImpact {
        diagnostics: Vec::new(),
        declarations: 0,
        missing_plugins: Vec::new(),
        affected_plugins: affected.to_vec(),
        source_set_hash: empty_hash(),
        semantic_hash: empty_hash(),
      },
    }
  }

  /// Restore registrations, choices, and enablement to a previous state.
  fn restore_runtime(
    &self,
    previous_state: &State,
    installed: &[InstalledPackage],
  ) -> Result<Vec<Diagnostic>, ManagerError> {
    let installed_owned = if installed.is_empty() {
      self.store.installed()?
    } else {
      installed.to_vec()
    };
    let mut warnings: Vec<String> = Vec::new();
    let inputs = self.config_inputs();
    self.with_loader(|loader| {
      sync_registrations(
        self,
        loader,
        &installed_owned,
        &previous_state.selected,
        &mut warnings,
      )?;
      for (plugin_id, provider) in &previous_state.choices {
        let plugin_id = parse_plugin_id(plugin_id)?;
        loader.set_choice(&plugin_id, Some(provider.clone()));
      }
      for (plugin_id, enabled) in &previous_state.enabled {
        let plugin_id = parse_plugin_id(plugin_id)?;
        loader.set_enabled(&plugin_id, *enabled);
      }
      let report = loader.reconcile(&inputs);
      self.cache_loader(loader);
      Ok::<_, ManagerError>(loader_diagnostics(&report.diagnostics))
    })?
  }

  /// Check that planned plugin declarations can be registered.
  fn prevalidate_registration(
    &self,
    intent: &Intent,
    installed: &[InstalledPackage],
    views: &[PluginView],
  ) -> Result<(), ManagerError> {
    if !matches!(intent.kind, IntentKind::Selection { .. }) {
      return Ok(());
    }
    let mut registry = self.registry.lock().expect("manager registry lock").clone();
    let _ = (installed, views);
    for artifact in &intent.artifacts {
      if artifact.action != ChangeAction::Installed && artifact.action != ChangeAction::Updated {
        continue;
      }
      let Some(candidate) = installed.iter().find(|record| {
        record.manifest.id == artifact.id && record.manifest.version.to_string() == artifact.version
      }) else {
        continue;
      };
      for plugin in &candidate.manifest.plugins {
        let registration = fibrae_config::PluginRegistration {
          id: plugin.id.clone(),
          node_kind: Some(plugin.node_kind),
          schema: Some(plugin.schema.clone()),
          dependencies: plugin.dependencies.clone(),
          conflicts: plugin.conflicts.clone(),
        };
        if let Err(error) = registry.register(registration) {
          return Err(ManagerError::InvalidRequest(format!(
            "plugin `{}` cannot be registered: {error}",
            plugin.id
          )));
        }
      }
    }
    Ok(())
  }

  fn apply_plan(
    &self,
    intent: &Intent,
    previous_state: &State,
    _installed_before: &[InstalledPackage],
    views_before: &[PluginView],
    artifacts_before: &[LoaderArtifactView],
  ) -> Result<Applied, ManagerError> {
    if !intent.changed {
      return Ok(unchanged(intent, previous_state));
    }
    match &intent.kind {
      IntentKind::Selection {
        selection,
        resolved,
        root_version,
      } => self.apply_selection(
        intent,
        previous_state,
        resolved,
        selection,
        root_version,
        views_before,
        artifacts_before,
      ),
      IntentKind::Uninstall { targets, versions } => self.apply_uninstall(
        intent,
        previous_state,
        targets,
        versions,
        views_before,
        artifacts_before,
      ),
      IntentKind::SelectProvider {
        plugin_id,
        provider,
      } => self.apply_select(intent, previous_state, plugin_id, provider, views_before),
      IntentKind::Enable { plugin_id, enabled } => {
        self.apply_enable(intent, previous_state, plugin_id, *enabled, views_before)
      }
      IntentKind::Configuration => Ok(unchanged(intent, previous_state)),
    }
  }

  #[allow(clippy::too_many_arguments)]
  fn apply_selection(
    &self,
    intent: &Intent,
    previous_state: &State,
    resolved: &[crate::intent::ResolvedPackage],
    selection: &crate::intent::SelectionIntent,
    root_version: &str,
    views_before: &[PluginView],
    artifacts_before: &[LoaderArtifactView],
  ) -> Result<Applied, ManagerError> {
    let mut warnings = intent.warnings.clone();
    let mut events: Vec<Event> = Vec::new();
    let mut package_changes: Vec<PackageChange> = Vec::new();
    for package in resolved.iter().filter(|package| package.needs_install) {
      let Some(directory) = package.directory.clone() else {
        return Err(ManagerError::InvalidRequest(
          "planned package has no source directory".into(),
        ));
      };
      let (local, report) = verify_planned_package(&directory, &self.trust, &package.manifest)?;
      validate_source_package(&package.manifest, &report)?;
      self
        .store
        .install(&local, &report, package.source.clone())?;
      let version = package.manifest.version.to_string();
      package_changes.push(PackageChange {
        id: package.manifest.id.clone(),
        version: version.clone(),
        action: ChangeAction::Installed,
      });
      events.push(Event {
        code: "installed".to_owned(),
        id: package.manifest.id.clone(),
        version: Some(version.clone()),
        message: format!("installed {} {version}", package.manifest.id),
      });
    }
    let installed_now = self.store.installed()?;
    let mut new_state = previous_state.clone();
    new_state.selected = selection.selected.clone();
    new_state.previous = selection.previous.clone();
    let previous_configuration = self
      .configuration
      .lock()
      .expect("manager configuration lock")
      .clone();
    let (unload_outcomes, report, in_progress) = self.with_loader(|loader| {
      let unload_outcomes = sync_registrations(
        self,
        loader,
        &installed_now,
        &new_state.selected,
        &mut warnings,
      )?;
      if let Some(configuration) =
        self.recompose_applied(loader, &installed_now, &new_state.selected, &mut warnings)
      {
        *self
          .configuration
          .lock()
          .expect("manager configuration lock") = configuration;
      }
      let inputs = self.config_inputs();
      let report = loader.reconcile(&inputs);
      let in_progress = loader.in_progress();
      self.cache_loader(loader);
      Ok::<_, ManagerError>((unload_outcomes, report, in_progress))
    })??;
    let attempt_views = self.current_views();
    let affected =
      affected_for_registry(intent, views_before, artifacts_before, &new_state.selected);
    let outcomes = collect_outcomes(&unload_outcomes, &report.outcomes, &affected);
    let diagnostics = self.operation_diagnostics(&report.diagnostics);
    let failed = outcomes.iter().any(|outcome| !outcome_ok(outcome))
      || report.restart_required
      || report.recovery_required;
    if failed {
      *self
        .configuration
        .lock()
        .expect("manager configuration lock") = previous_configuration;
      let mut diagnostics = diagnostics;
      if let Ok(restore) = self.restore_runtime(previous_state, &installed_now) {
        diagnostics.extend(restore);
      }
      let error_code = outcomes
        .iter()
        .find(|outcome| !outcome_ok(outcome))
        .map(outcome_error_code)
        .or_else(|| {
          if report.restart_required || report.recovery_required {
            Some(codes::ARTIFACT.to_owned())
          } else {
            None
          }
        });
      let plugin_changes = plugin_changes(&outcomes, &attempt_views, &previous_state.enabled);
      let root = resolved
        .iter()
        .find(|package| package.manifest.id == intent.target);
      return Ok(Applied {
        state: previous_state.clone(),
        succeeded: false,
        error_code,
        history_version: Some(root_version.to_owned()),
        history_signer: root.and_then(|package| package.signer()),
        history_payload_digest: root.map(|package| package.payload_digest()),
        artifact_changes: Vec::new(),
        package_changes,
        plugin_changes,
        plugin_outcomes: outcomes,
        warnings,
        diagnostics,
        restart_required: report.restart_required,
        recovery_required: report.recovery_required,
        events: Vec::new(),
        pending: PendingWork::None,
      });
    }
    let mut success_events = events;
    match intent.operation {
      "update" => success_events.push(Event {
        code: "updated".to_owned(),
        id: intent.target.clone(),
        version: Some(root_version.to_owned()),
        message: format!("updated {} to {root_version}", intent.target),
      }),
      "rollback" => success_events.push(Event {
        code: "rolled_back".to_owned(),
        id: intent.target.clone(),
        version: Some(root_version.to_owned()),
        message: format!("rolled back {} to {root_version}", intent.target),
      }),
      _ => {}
    }
    let root = resolved
      .iter()
      .find(|package| package.manifest.id == intent.target);
    let pending = if in_progress {
      PendingWork::Reload(Box::new(ReloadWork {
        plugin_ids: affected.iter().cloned().collect(),
        // A deferred selection failure restores the previous configuration as
        // well as the previous runtime.
        revert: Some(ConfigRevert {
          configuration: previous_configuration,
        }),
      }))
    } else {
      PendingWork::None
    };
    let plugin_changes = plugin_changes(&outcomes, &attempt_views, &new_state.enabled);
    Ok(Applied {
      state: new_state,
      succeeded: true,
      error_code: None,
      history_version: Some(root_version.to_owned()),
      history_signer: root.and_then(|package| package.signer()),
      history_payload_digest: root.map(|package| package.payload_digest()),
      artifact_changes: intent.artifact_changes.clone(),
      package_changes,
      plugin_changes,
      plugin_outcomes: outcomes,
      warnings,
      diagnostics,
      restart_required: report.restart_required,
      recovery_required: report.recovery_required,
      events: success_events,
      pending,
    })
  }

  fn apply_uninstall(
    &self,
    intent: &Intent,
    previous_state: &State,
    targets: &[String],
    versions: &[(String, Version)],
    views_before: &[PluginView],
    artifacts_before: &[LoaderArtifactView],
  ) -> Result<Applied, ManagerError> {
    let mut warnings = intent.warnings.clone();
    let mut new_state = previous_state.clone();
    for target in targets {
      new_state.selected.remove(target);
      new_state.previous.remove(target);
    }
    let previous_configuration = self
      .configuration
      .lock()
      .expect("manager configuration lock")
      .clone();
    let installed = self.store.installed()?;
    let inputs = self.config_inputs();
    let mut outcomes: Vec<PluginOutcome> = Vec::new();
    let mut diagnostics: Vec<Diagnostic> = Vec::new();
    let mut pending = false;
    let mut release_failed = false;
    let (report, in_progress) = self.with_loader(|loader| {
      for target in targets {
        let id = artifact_id(target)?;
        let status = loader.remove_dynamic_artifact(&id);
        outcomes.extend(status.outcomes.clone());
        diagnostics.extend(loader_diagnostics(&status.diagnostics));
        if status.reloads_in_progress || status.code_handles > 0 {
          pending = true;
        }
        if status.release_failed {
          release_failed = true;
        }
      }
      if let Some(configuration) =
        self.recompose_applied(loader, &installed, &new_state.selected, &mut warnings)
      {
        *self
          .configuration
          .lock()
          .expect("manager configuration lock") = configuration;
      }
      let report = loader.reconcile(&inputs);
      let in_progress = loader.in_progress();
      self.cache_loader(loader);
      Ok::<_, ManagerError>((report, in_progress))
    })??;
    let attempt_views = self.current_views();
    let affected =
      affected_for_registry(intent, views_before, artifacts_before, &new_state.selected);
    let outcomes = collect_outcomes(&outcomes, &report.outcomes, &affected);
    diagnostics.extend(loader_diagnostics(&report.diagnostics));
    let failed = release_failed
      || outcomes.iter().any(|outcome| !outcome_ok(outcome))
      || report.restart_required
      || report.recovery_required;
    let artifact_changes: Vec<ArtifactChange> = intent.artifact_changes.clone();
    let package_changes: Vec<PackageChange> = intent.package_changes.clone();
    if failed {
      // A failed uninstall keeps the previous selection and restores the old
      // runtime and configuration. A failed release reports recovery required
      // while the code remains mapped; the selection is kept so a retry can
      // remove the artifact once the handle drains.
      *self
        .configuration
        .lock()
        .expect("manager configuration lock") = previous_configuration;
      if let Ok(restore) = self.restore_runtime(previous_state, &[]) {
        diagnostics.extend(restore);
      }
      let error_code = outcomes
        .iter()
        .find(|outcome| !outcome_ok(outcome))
        .map(outcome_error_code)
        .or_else(|| Some(codes::ARTIFACT.to_owned()));
      let plugin_changes = plugin_changes(&outcomes, &attempt_views, &previous_state.enabled);
      return Ok(Applied {
        state: previous_state.clone(),
        succeeded: false,
        error_code,
        history_version: None,
        history_signer: None,
        history_payload_digest: None,
        artifact_changes: Vec::new(),
        package_changes: Vec::new(),
        plugin_changes,
        plugin_outcomes: outcomes,
        warnings,
        diagnostics,
        restart_required: report.restart_required,
        recovery_required: release_failed || report.recovery_required,
        events: Vec::new(),
        pending: PendingWork::None,
      });
    }
    if pending || in_progress {
      let plugin_changes = plugin_changes(&outcomes, &attempt_views, &new_state.enabled);
      return Ok(Applied {
        state: new_state,
        succeeded: true,
        error_code: None,
        history_version: None,
        history_signer: None,
        history_payload_digest: None,
        artifact_changes: Vec::new(),
        package_changes: Vec::new(),
        plugin_changes,
        plugin_outcomes: outcomes,
        warnings,
        diagnostics,
        restart_required: report.restart_required,
        recovery_required: report.recovery_required,
        events: Vec::new(),
        pending: PendingWork::Uninstall(Box::new(UninstallWork {
          targets: targets.to_vec(),
          versions: versions.to_vec(),
          artifact_changes,
          package_changes,
          // A failed deferred uninstall restores the previous configuration.
          revert: Some(ConfigRevert {
            configuration: previous_configuration,
          }),
        })),
      });
    }
    let mut events: Vec<Event> = Vec::new();
    for (target, version) in versions {
      let id = artifact_id(target)?;
      match self.store.remove(&id, version) {
        Ok(()) => {
          events.push(Event {
            code: "removed".to_owned(),
            id: target.clone(),
            version: Some(version.to_string()),
            message: format!("removed {target} {version}"),
          });
        }
        Err(fibrae_distribution::DistributionError::NotInstalled(_)) => {}
        Err(error) => return Err(error.into()),
      }
    }
    let plugin_changes = plugin_changes(&outcomes, &attempt_views, &new_state.enabled);
    Ok(Applied {
      state: new_state,
      succeeded: true,
      error_code: None,
      history_version: None,
      history_signer: None,
      history_payload_digest: None,
      artifact_changes,
      package_changes,
      plugin_changes,
      plugin_outcomes: outcomes,
      warnings,
      diagnostics,
      restart_required: report.restart_required,
      recovery_required: report.recovery_required,
      events,
      pending: PendingWork::None,
    })
  }

  fn apply_select(
    &self,
    intent: &Intent,
    previous_state: &State,
    plugin_id: &PluginId,
    provider: &ProviderId,
    views_before: &[PluginView],
  ) -> Result<Applied, ManagerError> {
    let previous_choice = previous_state.choices.get(plugin_id.as_str()).cloned();
    let mut new_state = previous_state.clone();
    new_state
      .choices
      .insert(plugin_id.as_str().to_owned(), provider.clone());
    let previous_configuration = self
      .configuration
      .lock()
      .expect("manager configuration lock")
      .clone();
    let mut warnings = intent.warnings.clone();
    let installed = self.store.installed()?;
    let inputs = self.config_inputs();
    let (report, in_progress) = self.with_loader(|loader| {
      loader.set_choice(plugin_id, Some(provider.clone()));
      if let Some(configuration) =
        self.recompose_applied(loader, &installed, &new_state.selected, &mut warnings)
      {
        *self
          .configuration
          .lock()
          .expect("manager configuration lock") = configuration;
      }
      let report = loader.reconcile(&inputs);
      let in_progress = loader.in_progress();
      self.cache_loader(loader);
      Ok::<_, ManagerError>((report, in_progress))
    })??;
    let attempt_views = self.current_views();
    let affected: BTreeSet<PluginId> = [plugin_id.clone()].into_iter().collect();
    let outcomes = collect_outcomes(&[], &report.outcomes, &affected);
    let mut diagnostics = self.operation_diagnostics(&report.diagnostics);
    let failed = outcomes.iter().any(|outcome| !outcome_ok(outcome))
      || report.restart_required
      || report.recovery_required;
    if failed {
      *self
        .configuration
        .lock()
        .expect("manager configuration lock") = previous_configuration.clone();
      let inputs = self.config_inputs();
      let restore = self.with_loader(|loader| {
        loader.set_choice(plugin_id, previous_choice);
        let restore = loader.reconcile(&inputs);
        self.cache_loader(loader);
        loader_diagnostics(&restore.diagnostics)
      })?;
      diagnostics.extend(restore);
      let error_code = outcomes
        .iter()
        .find(|outcome| !outcome_ok(outcome))
        .map(outcome_error_code)
        .or_else(|| Some(codes::ARTIFACT.to_owned()));
      let plugin_changes = plugin_changes(&outcomes, &attempt_views, &previous_state.enabled);
      return Ok(Applied {
        state: previous_state.clone(),
        succeeded: false,
        error_code,
        history_version: None,
        history_signer: None,
        history_payload_digest: None,
        artifact_changes: Vec::new(),
        package_changes: Vec::new(),
        plugin_changes,
        plugin_outcomes: outcomes,
        warnings,
        diagnostics,
        restart_required: report.restart_required,
        recovery_required: report.recovery_required,
        events: Vec::new(),
        pending: PendingWork::None,
      });
    }
    let _ = views_before;
    let plugin_changes = plugin_changes(&outcomes, &attempt_views, &new_state.enabled);
    let pending = if in_progress {
      PendingWork::Reload(Box::new(ReloadWork {
        plugin_ids: affected.into_iter().collect(),
        // A failed deferred provider switch restores the previous configuration
        // as well as the previous choice.
        revert: Some(ConfigRevert {
          configuration: previous_configuration,
        }),
      }))
    } else {
      PendingWork::None
    };
    Ok(Applied {
      state: new_state,
      succeeded: true,
      error_code: None,
      history_version: None,
      history_signer: None,
      history_payload_digest: None,
      artifact_changes: Vec::new(),
      package_changes: Vec::new(),
      plugin_changes,
      plugin_outcomes: outcomes,
      warnings,
      diagnostics,
      restart_required: report.restart_required,
      recovery_required: report.recovery_required,
      events: vec![Event {
        code: "provider_selected".to_owned(),
        id: plugin_id.as_str().to_owned(),
        version: None,
        message: format!(
          "selected provider {}:{} for {plugin_id}",
          provider.artifact, provider.plugin_id
        ),
      }],
      pending,
    })
  }

  fn apply_enable(
    &self,
    intent: &Intent,
    previous_state: &State,
    plugin_id: &PluginId,
    enabled: bool,
    _views_before: &[PluginView],
  ) -> Result<Applied, ManagerError> {
    let previous_enabled = previous_state.enabled.get(plugin_id.as_str()).copied();
    let mut new_state = previous_state.clone();
    new_state
      .enabled
      .insert(plugin_id.as_str().to_owned(), enabled);
    let previous_configuration = self
      .configuration
      .lock()
      .expect("manager configuration lock")
      .clone();
    let mut warnings = intent.warnings.clone();
    let installed = self.store.installed()?;
    let inputs = self.config_inputs();
    let (report, in_progress) = self.with_loader(|loader| {
      loader.set_enabled(plugin_id, enabled);
      if let Some(configuration) =
        self.recompose_applied(loader, &installed, &new_state.selected, &mut warnings)
      {
        *self
          .configuration
          .lock()
          .expect("manager configuration lock") = configuration;
      }
      let report = loader.reconcile(&inputs);
      let in_progress = loader.in_progress();
      self.cache_loader(loader);
      Ok::<_, ManagerError>((report, in_progress))
    })??;
    let attempt_views = self.current_views();
    let affected: BTreeSet<PluginId> = [plugin_id.clone()].into_iter().collect();
    let mut outcomes = collect_outcomes(&[], &report.outcomes, &affected);
    let mut diagnostics = self.operation_diagnostics(&report.diagnostics);
    let unknown = attempt_views
      .iter()
      .find(|view| &view.plugin_id == plugin_id)
      .is_none_or(|view| view.candidates.is_empty());
    // The loader prunes an enabled plugin with no candidates, so enabling an
    // unknown plugin has no loader outcome. Report the missing state here.
    if outcomes.is_empty() && unknown && enabled {
      outcomes.push(PluginOutcome::new(
        plugin_id,
        PluginAction::Unchanged,
        PluginStatus::NotLoaded {
          reason: fibrae_loader::NotLoadedReason::Missing,
        },
      ));
    }
    let failed = outcomes.iter().any(|outcome| {
      if outcome_ok(outcome) {
        return false;
      }
      if enabled
        && matches!(
          outcome.status,
          PluginStatus::NotLoaded {
            reason: fibrae_loader::NotLoadedReason::Missing
          }
        )
        && unknown
      {
        return false;
      }
      true
    }) || report.restart_required
      || report.recovery_required;
    if failed {
      *self
        .configuration
        .lock()
        .expect("manager configuration lock") = previous_configuration.clone();
      let inputs = self.config_inputs();
      let restore = self.with_loader(|loader| {
        loader.set_enabled(plugin_id, previous_enabled.unwrap_or(true));
        let restore = loader.reconcile(&inputs);
        self.cache_loader(loader);
        loader_diagnostics(&restore.diagnostics)
      })?;
      diagnostics.extend(restore);
      let error_code = outcomes
        .iter()
        .find(|outcome| !outcome_ok(outcome))
        .map(outcome_error_code)
        .or_else(|| Some(codes::ARTIFACT.to_owned()));
      let plugin_changes = plugin_changes(&outcomes, &attempt_views, &previous_state.enabled);
      return Ok(Applied {
        state: previous_state.clone(),
        succeeded: false,
        error_code,
        history_version: None,
        history_signer: None,
        history_payload_digest: None,
        artifact_changes: Vec::new(),
        package_changes: Vec::new(),
        plugin_changes,
        plugin_outcomes: outcomes,
        warnings,
        diagnostics,
        restart_required: report.restart_required,
        recovery_required: report.recovery_required,
        events: Vec::new(),
        pending: PendingWork::None,
      });
    }
    if unknown && enabled {
      warnings.push(format!("plugin `{plugin_id}` has no provider candidates"));
    }
    let plugin_changes = plugin_changes(&outcomes, &attempt_views, &new_state.enabled);
    let pending = if in_progress {
      PendingWork::Reload(Box::new(ReloadWork {
        plugin_ids: affected.into_iter().collect(),
        // A failed deferred enablement restores the previous configuration as
        // well as the previous enablement.
        revert: Some(ConfigRevert {
          configuration: previous_configuration,
        }),
      }))
    } else {
      PendingWork::None
    };
    Ok(Applied {
      state: new_state,
      succeeded: true,
      error_code: None,
      history_version: None,
      history_signer: None,
      history_payload_digest: None,
      artifact_changes: Vec::new(),
      package_changes: Vec::new(),
      plugin_changes,
      plugin_outcomes: outcomes,
      warnings,
      diagnostics,
      restart_required: report.restart_required,
      recovery_required: report.recovery_required,
      events: vec![Event {
        code: if enabled { "enabled" } else { "disabled" }.to_owned(),
        id: plugin_id.as_str().to_owned(),
        version: None,
        message: format!(
          "plugin {plugin_id} {}",
          if enabled { "enabled" } else { "disabled" }
        ),
      }],
      pending,
    })
  }

  fn operation_diagnostics(&self, report: &[fibrae_loader::LoaderDiagnostic]) -> Vec<Diagnostic> {
    let mut diagnostics = loader_diagnostics(report);
    if let Some(applied) = &self
      .configuration
      .lock()
      .expect("manager configuration lock")
      .applied
    {
      diagnostics.extend(applied.diagnostics.iter().cloned());
    }
    diagnostics
  }
}

/// The applied state for an unchanged request: no runtime work, one warning.
fn unchanged(intent: &Intent, previous_state: &State) -> Applied {
  Applied {
    state: previous_state.clone(),
    succeeded: true,
    error_code: None,
    history_version: intent.history_version.clone(),
    history_signer: intent.history_signer.clone(),
    history_payload_digest: intent.history_payload_digest.clone(),
    artifact_changes: Vec::new(),
    package_changes: Vec::new(),
    plugin_changes: Vec::new(),
    plugin_outcomes: Vec::new(),
    warnings: intent.warnings.clone(),
    diagnostics: Vec::new(),
    restart_required: false,
    recovery_required: false,
    events: Vec::new(),
    pending: PendingWork::None,
  }
}

/// Validate a intent before journaling: ABI and policy checks for every package
/// that will be installed or selected.
fn validate_plan(intent: &Intent) -> Result<(), ManagerError> {
  if let IntentKind::Selection { resolved, .. } = &intent.kind {
    for package in resolved {
      if package.manifest.abi.validate().is_err() {
        return Err(ManagerError::AbiMismatch(format!(
          "{} {}: package ABI does not match this host",
          package.manifest.id, package.manifest.version
        )));
      }
      if let Some(report) = &package.report
        && !report.allowed()
      {
        return Err(ManagerError::PolicyDenied(format!(
          "{} {}: {}",
          package.manifest.id,
          package.manifest.version,
          report.reasons.join("; ")
        )));
      }
      if let Some(record) = &package.installed_record
        && !record.report.allowed
      {
        return Err(ManagerError::PolicyDenied(format!(
          "{} {}: installed record is not verified",
          package.manifest.id, package.manifest.version
        )));
      }
    }
  }
  Ok(())
}

/// Plugins affected by a registry change: the intent targets plus every plugin
/// whose candidates come from an artifact whose registration changes.
fn affected_for_registry(
  intent: &Intent,
  views_before: &[PluginView],
  artifacts_before: &[LoaderArtifactView],
  selected: &BTreeMap<String, String>,
) -> BTreeSet<PluginId> {
  let mut affected: BTreeSet<PluginId> = intent.affected_plugins.iter().cloned().collect();
  let changed: BTreeSet<String> = artifacts_before
    .iter()
    .filter(|artifact| artifact.source == ProviderSource::Dynamic)
    .filter(|artifact| {
      selected.get(artifact.id.as_str()).map(String::as_str)
        != Some(artifact.version.to_string().as_str())
    })
    .map(|artifact| artifact.id.as_str().to_owned())
    .collect();
  for view in views_before {
    if view
      .candidates
      .iter()
      .any(|candidate| changed.contains(candidate.id.artifact.as_str()))
    {
      affected.insert(view.plugin_id.clone());
    }
  }
  affected
}

/// Merge unload and reconcile outcomes for affected plugins, latest wins.
fn collect_outcomes(
  unload: &[PluginOutcome],
  report: &[PluginOutcome],
  affected: &BTreeSet<PluginId>,
) -> Vec<PluginOutcome> {
  let mut map: BTreeMap<PluginId, PluginOutcome> = BTreeMap::new();
  for outcome in unload {
    if affected.contains(&outcome.plugin_id) {
      map.insert(outcome.plugin_id.clone(), outcome.clone());
    }
  }
  for outcome in report {
    if affected.contains(&outcome.plugin_id) {
      map.insert(outcome.plugin_id.clone(), outcome.clone());
    }
  }
  map.into_values().collect()
}

/// Whether a plugin outcome counts as success for an affected plugin.
fn outcome_ok(outcome: &PluginOutcome) -> bool {
  if outcome.action == PluginAction::Failed || outcome.restart_required || outcome.recovery_required
  {
    return false;
  }
  match outcome.status {
    PluginStatus::Loaded => true,
    // A disabled plugin is intentionally not loaded, and a plugin with no
    // provider is acceptable after an uninstall or an old version that no
    // longer supplies it. Every other reason is a real failure.
    PluginStatus::NotLoaded { reason } => matches!(
      reason,
      fibrae_loader::NotLoadedReason::Disabled | fibrae_loader::NotLoadedReason::Missing
    ),
  }
}

/// A stable error code for a failed plugin outcome.
fn outcome_error_code(outcome: &PluginOutcome) -> String {
  match outcome.status {
    PluginStatus::Loaded => codes::ARTIFACT.to_owned(),
    PluginStatus::NotLoaded { reason } => match reason {
      fibrae_loader::NotLoadedReason::Missing => "missing",
      fibrae_loader::NotLoadedReason::Disabled => "disabled",
      fibrae_loader::NotLoadedReason::DependencyMissing => "dependency_missing",
      fibrae_loader::NotLoadedReason::Conflict => "conflict",
      fibrae_loader::NotLoadedReason::AbiMismatch => "abi_mismatch",
      fibrae_loader::NotLoadedReason::TrustDenied => "trust_denied",
      fibrae_loader::NotLoadedReason::LoadFailed => "load_failed",
      fibrae_loader::NotLoadedReason::RestartRequired => "restart_required",
      fibrae_loader::NotLoadedReason::RecoveryRequired => "recovery_required",
    }
    .to_owned(),
  }
}

/// Parse a persisted plugin ID.
fn parse_plugin_id(text: &str) -> Result<PluginId, ManagerError> {
  PluginId::parse(text).map_err(|error| ManagerError::InvalidRequest(error.to_string()))
}

/// Reconcile loader registrations with a selected set: remove registrations
/// that no longer match and register the selected versions that are missing.
pub(crate) fn sync_registrations(
  inner: &Inner,
  loader: &mut Loader,
  installed: &[InstalledPackage],
  selected: &BTreeMap<String, String>,
  warnings: &mut Vec<String>,
) -> Result<Vec<PluginOutcome>, ManagerError> {
  let mut outcomes: Vec<PluginOutcome> = Vec::new();
  let current: Vec<(String, Version)> = loader
    .artifacts()
    .into_iter()
    .filter(|artifact| artifact.source == ProviderSource::Dynamic)
    .map(|artifact| (artifact.id.as_str().to_owned(), artifact.version))
    .collect();
  for (id, version) in &current {
    let desired = selected.get(id);
    if desired.map(String::as_str) == Some(version.to_string().as_str()) {
      continue;
    }
    let artifact = artifact_id(id)?;
    let status = loader.remove_dynamic_artifact(&artifact);
    outcomes.extend(status.outcomes);
    for diagnostic in &status.diagnostics {
      warnings.push(format!("{}: {}", diagnostic.code, diagnostic.message));
    }
    if status.reloads_in_progress {
      warnings.push(format!(
        "artifact `{id}` has a reload in progress; removal is deferred"
      ));
    }
    if status.release_failed {
      warnings.push(format!(
        "artifact `{id}` code release failed; code remains mapped"
      ));
    }
  }
  let registered: BTreeSet<String> = loader
    .artifacts()
    .into_iter()
    .filter(|artifact| artifact.source == ProviderSource::Dynamic)
    .map(|artifact| artifact.id.as_str().to_owned())
    .collect();
  for (id, version) in selected {
    if registered.contains(id) {
      continue;
    }
    let Some(record) = installed
      .iter()
      .find(|record| record.manifest.id == *id && record.manifest.version.to_string() == *version)
    else {
      warnings.push(format!(
        "selected package `{id}` {version} is not installed"
      ));
      continue;
    };
    validate_installed(record)?;
    let diagnostics = loader.register_dynamic_artifact(registration_for(record, &inner.store));
    if let Some(diagnostic) = diagnostics.first() {
      return Err(ManagerError::InvalidRequest(format!(
        "artifact `{id}` {version} could not be registered: {}",
        diagnostic.message
      )));
    }
  }
  Ok(outcomes)
}
