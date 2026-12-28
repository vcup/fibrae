//! Pure request planning: previews and the validation used before an
//! operation. Nothing here mutates the manager, the loader, or the store.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use fibrae_abi::ArtifactId;
use fibrae_config::PluginId;
use fibrae_distribution::{
  Candidate, Dependency, InstalledPackage, Manifest, PackageSource,
  TrustPolicy as PackageTrustPolicy, VerificationReport, read_local_package, verify_local_package,
};
use fibrae_loader::{PluginView, ProviderCandidate, ProviderId};
use semver::Version;

use crate::errors::ManagerError;
use crate::helpers::{
  candidate_manifests, check_conflicts, preferred_manifests, reverse_dependents, select_candidate,
  select_matching, version,
};
use crate::state::State;
use crate::types::{
  ArtifactChange, ArtifactPreview, ChangeAction, PackageChange, PackagePreview, ProviderPreview,
  Request,
};

/// Everything a intent needs from the manager. All values are read-only.
pub(crate) struct IntentContext<'a> {
  pub(crate) state: &'a State,
  pub(crate) installed: &'a [InstalledPackage],
  pub(crate) candidates: &'a [Candidate],
  pub(crate) views: &'a [PluginView],
  pub(crate) trust: &'a PackageTrustPolicy,
}

/// One package resolved for an install, update, or rollback.
#[derive(Clone, Debug)]
pub(crate) struct ResolvedPackage {
  pub(crate) manifest: Manifest,
  pub(crate) source: PackageSource,
  pub(crate) directory: Option<PathBuf>,
  pub(crate) report: Option<VerificationReport>,
  pub(crate) installed_record: Option<InstalledPackage>,
  pub(crate) needs_install: bool,
}

impl ResolvedPackage {
  /// Whether the package is allowed by verification and policy.
  pub(crate) fn allowed(&self) -> bool {
    match (&self.report, &self.installed_record) {
      (Some(report), _) => report.allowed(),
      (None, Some(record)) => record.report.allowed,
      (None, None) => false,
    }
  }

  /// The signer label recorded or verified for this package.
  pub(crate) fn signer(&self) -> Option<String> {
    match (&self.report, &self.installed_record) {
      (Some(report), _) => report.signer.clone(),
      (None, Some(record)) => record.report.signer.clone(),
      (None, None) => None,
    }
  }

  /// The payload digest recorded or verified for this package.
  pub(crate) fn payload_digest(&self) -> String {
    match (&self.report, &self.installed_record) {
      (Some(report), _) => report.payload_digest.clone(),
      (None, Some(record)) => record.report.payload_digest.clone(),
      (None, None) => String::new(),
    }
  }
}

/// Planned selection changes. Maps are complete: the success state uses them
/// as written.
#[derive(Clone, Debug, Default)]
pub(crate) struct SelectionIntent {
  pub(crate) selected: BTreeMap<String, String>,
  pub(crate) previous: BTreeMap<String, String>,
  pub(crate) changed: bool,
}

impl SelectionIntent {
  fn from_state(state: &State) -> Self {
    Self {
      selected: state.selected.clone(),
      previous: state.previous.clone(),
      changed: false,
    }
  }

  fn select(&mut self, id: &str, version: &str) {
    if self.selected.get(id).map(String::as_str) == Some(version) {
      return;
    }
    if let Some(old) = self.selected.get(id).cloned() {
      self.previous.insert(id.to_owned(), old);
    }
    self.selected.insert(id.to_owned(), version.to_owned());
    self.changed = true;
  }

  fn select_with_previous(&mut self, id: &str, version: &str, previous: &str) {
    self.previous.insert(id.to_owned(), previous.to_owned());
    self.selected.insert(id.to_owned(), version.to_owned());
    self.changed = true;
  }
}

/// The concrete effect a intent has when executed.
#[derive(Clone, Debug)]
pub(crate) enum IntentKind {
  /// Install, update, or rollback: packages and selection.
  Selection {
    selection: SelectionIntent,
    resolved: Vec<ResolvedPackage>,
    root_version: String,
  },
  /// Uninstall one artifact, optionally with reverse dependents.
  Uninstall {
    targets: Vec<String>,
    versions: Vec<(String, Version)>,
  },
  /// Select one provider candidate.
  SelectProvider {
    plugin_id: PluginId,
    provider: ProviderId,
  },
  /// Enable or disable one plugin.
  Enable { plugin_id: PluginId, enabled: bool },
  /// Apply a composed configuration candidate.
  Configuration,
}

/// A validated request intent shared by preview and execute.
#[derive(Clone, Debug)]
pub(crate) struct Intent {
  pub(crate) operation: &'static str,
  pub(crate) target: String,
  pub(crate) changed: bool,
  pub(crate) warnings: Vec<String>,
  pub(crate) artifacts: Vec<ArtifactPreview>,
  pub(crate) packages: Vec<PackagePreview>,
  pub(crate) providers: Vec<ProviderPreview>,
  pub(crate) affected_plugins: Vec<PluginId>,
  pub(crate) artifact_changes: Vec<ArtifactChange>,
  pub(crate) package_changes: Vec<PackageChange>,
  pub(crate) history_version: Option<String>,
  pub(crate) history_signer: Option<String>,
  pub(crate) history_payload_digest: Option<String>,
  pub(crate) kind: IntentKind,
}

/// Build a intent for a request. Pure: no state, loader, or store mutation.
pub(crate) fn prepare_intent(
  context: &IntentContext<'_>,
  request: &Request,
) -> Result<Intent, ManagerError> {
  match request {
    Request::Install { id, version } => {
      let (root, _) = select_candidate(context.candidates, id, version.as_deref())?;
      let resolved = resolve_root(&root, context)?;
      let mut selection = SelectionIntent::from_state(context.state);
      for manifest in &resolved {
        selection.select(&manifest.id, &manifest.version.to_string());
      }
      build_selection_plan(context, request, &root, resolved, selection, "install")
    }
    Request::Update { id } => {
      let current = match context.state.selected.get(id) {
        Some(version) => version.clone(),
        None => {
          let installed: Vec<&InstalledPackage> = context
            .installed
            .iter()
            .filter(|record| record.manifest.id == *id)
            .collect();
          let Some(highest) = installed
            .iter()
            .max_by(|left, right| left.manifest.version.cmp(&right.manifest.version))
          else {
            return Err(ManagerError::NotInstalled(id.clone()));
          };
          highest.manifest.version.to_string()
        }
      };
      let current_version = version(&current)?;
      let matching: Vec<Candidate> = context
        .candidates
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
      let (root, _) = select_matching(&matching, id, None)?;
      let resolved = resolve_root(&root, context)?;
      let mut selection = SelectionIntent::from_state(context.state);
      selection.select_with_previous(&root.id, &root.version.to_string(), &current);
      for manifest in &resolved {
        if manifest.id != root.id {
          selection.select(&manifest.id, &manifest.version.to_string());
        }
      }
      build_selection_plan(context, request, &root, resolved, selection, "update")
    }
    Request::Rollback { id } => {
      let Some(previous) = context.state.previous.get(id).cloned() else {
        return Err(ManagerError::InvalidRequest(format!(
          "no previous version for `{id}`"
        )));
      };
      let Some(record) = context.installed.iter().find(|record| {
        record.manifest.id == *id && record.manifest.version.to_string() == previous
      }) else {
        return Err(ManagerError::InvalidRequest(format!(
          "previous version `{previous}` of `{id}` is not installed"
        )));
      };
      let root = record.manifest.clone();
      let resolved = resolve_root(&root, context)?;
      let mut selection = SelectionIntent::from_state(context.state);
      let old = selection.selected.get(id).cloned();
      selection.selected.insert(id.clone(), previous.clone());
      if let Some(old) = old {
        selection.previous.insert(id.clone(), old);
      } else {
        selection.previous.remove(id);
      }
      if selection.selected.get(id) != context.state.selected.get(id) {
        selection.changed = true;
      }
      for manifest in &resolved {
        if manifest.id != root.id {
          selection.select(&manifest.id, &manifest.version.to_string());
        }
      }
      build_selection_plan(context, request, &root, resolved, selection, "rollback")
    }
    Request::Uninstall { id, cascade } => build_uninstall_plan(context, id, *cascade),
    Request::SelectProvider {
      plugin_id,
      provider,
    } => build_select_plan(context, request, plugin_id, provider),
    Request::EnablePlugin { plugin_id } => build_enable_plan(context, request, plugin_id, true),
    Request::DisablePlugin { plugin_id } => build_enable_plan(context, request, plugin_id, false),
  }
}

fn resolve_root(
  root: &Manifest,
  context: &IntentContext<'_>,
) -> Result<Vec<Manifest>, ManagerError> {
  let manifests = candidate_manifests(context.candidates, context.installed);
  let preferred = preferred_manifests(context.state, context.installed);
  let resolved = fibrae_distribution::resolve_preferring(
    &[Dependency {
      id: root.id.clone(),
      requirement: format!("={}", root.version),
    }],
    &manifests,
    &preferred,
  )?;
  check_conflicts(&resolved, context.installed)?;
  Ok(resolved)
}

fn build_selection_plan(
  context: &IntentContext<'_>,
  request: &Request,
  root: &Manifest,
  resolved: Vec<Manifest>,
  selection: SelectionIntent,
  operation: &'static str,
) -> Result<Intent, ManagerError> {
  let mut warnings: Vec<String> = Vec::new();
  let mut artifacts: Vec<ArtifactPreview> = Vec::new();
  let mut packages: Vec<PackagePreview> = Vec::new();
  let mut resolved_packages: Vec<ResolvedPackage> = Vec::new();
  let mut affected: BTreeSet<PluginId> = BTreeSet::new();
  let mut planned_plugins: Vec<(String, Version, fibrae_distribution::PluginManifest)> = Vec::new();
  let mut artifact_changes: Vec<ArtifactChange> = Vec::new();
  let mut package_changes: Vec<PackageChange> = Vec::new();
  let mut needs_install_any = false;
  let mut root_version = root.version.to_string();
  for manifest in &resolved {
    let is_root = manifest.id == root.id;
    let package = resolve_package(context, manifest, is_root, &mut warnings)?;
    let version_text = manifest.version.to_string();
    let installed_identical = package.installed_record.is_some();
    let selection_changed = selection.selected.get(&manifest.id).map(String::as_str)
      != context.state.selected.get(&manifest.id).map(String::as_str);
    let action = if is_root && operation == "update" {
      ChangeAction::Updated
    } else if is_root && operation == "rollback" {
      if selection_changed {
        ChangeAction::RolledBack
      } else {
        ChangeAction::Kept
      }
    } else if package.needs_install {
      ChangeAction::Installed
    } else if selection_changed {
      ChangeAction::Selected
    } else {
      ChangeAction::Kept
    };
    let package_action = if package.needs_install {
      ChangeAction::Installed
    } else {
      ChangeAction::Kept
    };
    artifacts.push(ArtifactPreview {
      id: manifest.id.clone(),
      version: version_text.clone(),
      source: package.source.clone(),
      plugins: manifest
        .plugins
        .iter()
        .map(|plugin| plugin.id.clone())
        .collect(),
      dependencies: manifest.dependencies.clone(),
      conflicts: manifest.conflicts.clone(),
      installed: installed_identical,
      selected: context.state.selected.get(&manifest.id) == Some(&version_text),
      previous: context.state.previous.get(&manifest.id) == Some(&version_text),
      allowed: package.allowed(),
      abi_ok: manifest.abi.validate().is_ok(),
      action,
    });
    packages.push(package_preview(
      &package,
      installed_identical,
      package_action,
    ));
    if !package.allowed() {
      warnings.push(format!(
        "package `{}` {} is not allowed by verification or policy",
        manifest.id, version_text
      ));
    }
    if manifest.abi.validate().is_err() {
      warnings.push(format!(
        "package `{}` {} declares an ABI that does not match this host",
        manifest.id, version_text
      ));
    }
    if action != ChangeAction::Kept {
      artifact_changes.push(ArtifactChange {
        id: manifest.id.clone(),
        version: version_text.clone(),
        action,
      });
    }
    if package_action != ChangeAction::Kept {
      package_changes.push(PackageChange {
        id: manifest.id.clone(),
        version: version_text.clone(),
        action: package_action,
      });
    }
    if package.needs_install {
      needs_install_any = true;
    }
    for plugin in &manifest.plugins {
      affected.insert(plugin.id.clone());
      planned_plugins.push((
        manifest.id.clone(),
        manifest.version.clone(),
        plugin.clone(),
      ));
    }
    if is_root {
      root_version = version_text;
    }
    resolved_packages.push(package);
  }
  let changed = selection.changed || needs_install_any;
  if !changed {
    let id = match request {
      Request::Install { id, .. } | Request::Update { id } | Request::Rollback { id } => id,
      _ => &root.id,
    };
    warnings.push(format!("`{id}` {root_version} is already selected"));
  }
  let affected_plugins: Vec<PluginId> = affected.into_iter().collect();
  let providers = providers_for(
    &affected_plugins,
    context.views,
    context.state,
    None,
    None,
    &planned_plugins,
  );
  Ok(Intent {
    operation,
    target: request.target(),
    changed,
    warnings,
    artifacts,
    packages,
    providers,
    affected_plugins,
    artifact_changes,
    package_changes,
    history_version: Some(root_version.clone()),
    history_signer: resolved_packages
      .iter()
      .find(|package| package.manifest.id == root.id)
      .and_then(|package| package.signer()),
    history_payload_digest: resolved_packages
      .iter()
      .find(|package| package.manifest.id == root.id)
      .map(|package| package.payload_digest()),
    kind: IntentKind::Selection {
      selection,
      resolved: resolved_packages,
      root_version,
    },
  })
}

fn resolve_package(
  context: &IntentContext<'_>,
  manifest: &Manifest,
  is_root: bool,
  warnings: &mut Vec<String>,
) -> Result<ResolvedPackage, ManagerError> {
  let installed_identical = context.installed.iter().find(|record| {
    record.manifest.id == manifest.id
      && record.manifest.version == manifest.version
      && &record.manifest == manifest
  });
  if let Some(record) = installed_identical {
    let source_candidate = context
      .candidates
      .iter()
      .find(|candidate| candidate.manifest == *manifest);
    if source_candidate.is_none() && !is_root {
      warnings.push(format!(
        "dependency {} {} is satisfied by the installed package; no source candidate was found",
        manifest.id, manifest.version
      ));
    }
    return Ok(ResolvedPackage {
      manifest: manifest.clone(),
      source: record.source.clone(),
      directory: None,
      report: None,
      installed_record: Some(record.clone()),
      needs_install: false,
    });
  }
  if context
    .installed
    .iter()
    .any(|record| record.manifest.id == manifest.id && record.manifest.version == manifest.version)
  {
    return Err(ManagerError::InvalidRequest(format!(
      "{} {} is already installed with different content",
      manifest.id, manifest.version
    )));
  }
  let Some(candidate) = context
    .candidates
    .iter()
    .find(|candidate| candidate.manifest == *manifest)
  else {
    return Err(ManagerError::Dependency(
      fibrae_distribution::ResolutionError::Missing {
        id: manifest.id.clone(),
        requirement: format!("={}", manifest.version),
      },
    ));
  };
  let Some(directory) = candidate.directory.clone() else {
    return Err(ManagerError::InvalidRequest(format!(
      "candidate {} {} has no local directory",
      manifest.id, manifest.version
    )));
  };
  let local = read_local_package(&directory)?;
  if local.manifest != *manifest {
    return Err(ManagerError::Stale);
  }
  let report = verify_local_package(&local, context.trust)?;
  Ok(ResolvedPackage {
    manifest: manifest.clone(),
    source: candidate.source.clone(),
    directory: Some(directory),
    report: Some(report),
    installed_record: None,
    needs_install: true,
  })
}

fn package_preview(
  package: &ResolvedPackage,
  installed: bool,
  action: ChangeAction,
) -> PackagePreview {
  let manifest = &package.manifest;
  let abi_ok = manifest.abi.validate().is_ok();
  match (&package.report, &package.installed_record) {
    (Some(report), _) => PackagePreview {
      id: manifest.id.clone(),
      version: manifest.version.to_string(),
      source: package.source.clone(),
      signature: signature_name(report),
      signer: report.signer.clone(),
      key_id: report.key_id.clone(),
      manifest_digest: report.manifest_digest.clone(),
      payload_digest: report.payload_digest.clone(),
      digest_ok: report.digest_ok,
      size_ok: report.size_ok,
      abi_ok: report.abi_ok,
      allowed: report.allowed(),
      reasons: report.reasons.clone(),
      installed,
      action,
    },
    (None, Some(record)) => PackagePreview {
      id: manifest.id.clone(),
      version: manifest.version.to_string(),
      source: package.source.clone(),
      signature: record.report.signature.clone(),
      signer: record.report.signer.clone(),
      key_id: record.report.key_id.clone(),
      manifest_digest: record.manifest_digest.clone(),
      payload_digest: record.report.payload_digest.clone(),
      digest_ok: record.report.allowed,
      size_ok: record.report.allowed,
      abi_ok,
      allowed: record.report.allowed,
      reasons: record.report.reasons.clone(),
      installed,
      action,
    },
    (None, None) => PackagePreview {
      id: manifest.id.clone(),
      version: manifest.version.to_string(),
      source: package.source.clone(),
      signature: "unsigned".to_owned(),
      signer: None,
      key_id: None,
      manifest_digest: String::new(),
      payload_digest: String::new(),
      digest_ok: false,
      size_ok: false,
      abi_ok,
      allowed: false,
      reasons: vec!["package is not verified".to_owned()],
      installed,
      action,
    },
  }
}

fn signature_name(report: &VerificationReport) -> String {
  match report.signature {
    fibrae_distribution::SignatureStatus::Trusted => "trusted",
    fibrae_distribution::SignatureStatus::Untrusted => "untrusted",
    fibrae_distribution::SignatureStatus::Unsigned => "unsigned",
    fibrae_distribution::SignatureStatus::Invalid => "invalid",
  }
  .to_owned()
}

fn build_uninstall_plan(
  context: &IntentContext<'_>,
  id: &str,
  cascade: bool,
) -> Result<Intent, ManagerError> {
  let records: Vec<&InstalledPackage> = context
    .installed
    .iter()
    .filter(|record| record.manifest.id == id)
    .collect();
  if records.is_empty() {
    return Err(ManagerError::NotInstalled(id.to_owned()));
  }
  let dependents = reverse_dependents(context.installed, id);
  if !dependents.is_empty() && !cascade {
    return Err(ManagerError::ReverseDependency(format!(
      "installed packages depend on `{id}`: {}",
      dependents.join(", ")
    )));
  }
  let mut targets = dependents;
  targets.push(id.to_owned());
  let mut versions: Vec<(String, Version)> = Vec::new();
  let mut artifacts: Vec<ArtifactPreview> = Vec::new();
  let mut packages: Vec<PackagePreview> = Vec::new();
  let mut affected: BTreeSet<PluginId> = BTreeSet::new();
  let mut artifact_changes: Vec<ArtifactChange> = Vec::new();
  let mut package_changes: Vec<PackageChange> = Vec::new();
  for target in &targets {
    let mut target_versions: Vec<&InstalledPackage> = context
      .installed
      .iter()
      .filter(|record| record.manifest.id == *target)
      .collect();
    target_versions.sort_by(|left, right| right.manifest.version.cmp(&left.manifest.version));
    for record in target_versions {
      let version_text = record.manifest.version.to_string();
      versions.push((target.clone(), record.manifest.version.clone()));
      artifacts.push(ArtifactPreview {
        id: target.clone(),
        version: version_text.clone(),
        source: record.source.clone(),
        plugins: record
          .manifest
          .plugins
          .iter()
          .map(|plugin| plugin.id.clone())
          .collect(),
        dependencies: record.manifest.dependencies.clone(),
        conflicts: record.manifest.conflicts.clone(),
        installed: true,
        selected: context.state.selected.get(target) == Some(&version_text),
        previous: context.state.previous.get(target) == Some(&version_text),
        allowed: record.report.allowed,
        abi_ok: record.manifest.abi.validate().is_ok(),
        action: ChangeAction::Removed,
      });
      packages.push(PackagePreview {
        id: target.clone(),
        version: version_text.clone(),
        source: record.source.clone(),
        signature: record.report.signature.clone(),
        signer: record.report.signer.clone(),
        key_id: record.report.key_id.clone(),
        manifest_digest: record.manifest_digest.clone(),
        payload_digest: record.report.payload_digest.clone(),
        digest_ok: record.report.allowed,
        size_ok: record.report.allowed,
        abi_ok: record.manifest.abi.validate().is_ok(),
        allowed: record.report.allowed,
        reasons: record.report.reasons.clone(),
        installed: true,
        action: ChangeAction::Removed,
      });
      artifact_changes.push(ArtifactChange {
        id: target.clone(),
        version: version_text.clone(),
        action: ChangeAction::Removed,
      });
      package_changes.push(PackageChange {
        id: target.clone(),
        version: version_text,
        action: ChangeAction::Removed,
      });
      for plugin in &record.manifest.plugins {
        affected.insert(plugin.id.clone());
      }
    }
  }
  let affected_plugins: Vec<PluginId> = affected.into_iter().collect();
  let providers = providers_for(
    &affected_plugins,
    context.views,
    context.state,
    None,
    None,
    &[],
  );
  Ok(Intent {
    operation: "uninstall",
    target: id.to_owned(),
    changed: true,
    warnings: Vec::new(),
    artifacts,
    packages,
    providers,
    affected_plugins,
    artifact_changes,
    package_changes,
    history_version: None,
    history_signer: None,
    history_payload_digest: None,
    kind: IntentKind::Uninstall { targets, versions },
  })
}

fn build_select_plan(
  context: &IntentContext<'_>,
  request: &Request,
  plugin_id: &PluginId,
  provider: &ProviderId,
) -> Result<Intent, ManagerError> {
  let Some(view) = context
    .views
    .iter()
    .find(|view| &view.plugin_id == plugin_id)
  else {
    return Err(ManagerError::InvalidRequest(format!(
      "plugin `{plugin_id}` has no provider candidates"
    )));
  };
  if view.candidates.is_empty() {
    return Err(ManagerError::InvalidRequest(format!(
      "plugin `{plugin_id}` has no provider candidates"
    )));
  }
  if !view
    .candidates
    .iter()
    .any(|candidate| &candidate.id == provider)
  {
    return Err(ManagerError::InvalidRequest(format!(
      "provider {}:{} is not a candidate for `{plugin_id}`",
      provider.artifact, provider.plugin_id
    )));
  }
  let current = context.state.choices.get(plugin_id.as_str());
  let changed = current != Some(provider);
  let mut warnings = Vec::new();
  if !changed {
    warnings.push(format!(
      "provider {}:{} is already selected for `{plugin_id}`",
      provider.artifact, provider.plugin_id
    ));
  }
  let affected = vec![plugin_id.clone()];
  let providers = providers_for(
    &affected,
    context.views,
    context.state,
    Some((plugin_id, provider)),
    None,
    &[],
  );
  Ok(Intent {
    operation: "select_provider",
    target: request.target(),
    changed,
    warnings,
    artifacts: Vec::new(),
    packages: Vec::new(),
    providers,
    affected_plugins: affected,
    artifact_changes: Vec::new(),
    package_changes: Vec::new(),
    history_version: None,
    history_signer: None,
    history_payload_digest: None,
    kind: IntentKind::SelectProvider {
      plugin_id: plugin_id.clone(),
      provider: provider.clone(),
    },
  })
}

fn build_enable_plan(
  context: &IntentContext<'_>,
  request: &Request,
  plugin_id: &PluginId,
  enabled: bool,
) -> Result<Intent, ManagerError> {
  let current = context
    .state
    .enabled
    .get(plugin_id.as_str())
    .copied()
    .unwrap_or(true);
  let changed = current != enabled;
  let mut warnings = Vec::new();
  if !changed {
    warnings.push(format!(
      "plugin `{plugin_id}` is already {}",
      if enabled { "enabled" } else { "disabled" }
    ));
  }
  let affected = vec![plugin_id.clone()];
  let providers = providers_for(
    &affected,
    context.views,
    context.state,
    None,
    Some((plugin_id, enabled)),
    &[],
  );
  Ok(Intent {
    operation: request.operation(),
    target: request.target(),
    changed,
    warnings,
    artifacts: Vec::new(),
    packages: Vec::new(),
    providers,
    affected_plugins: affected,
    artifact_changes: Vec::new(),
    package_changes: Vec::new(),
    history_version: None,
    history_signer: None,
    history_payload_digest: None,
    kind: IntentKind::Enable {
      plugin_id: plugin_id.clone(),
      enabled,
    },
  })
}

#[allow(clippy::too_many_arguments)]
fn providers_for(
  affected: &[PluginId],
  views: &[PluginView],
  state: &State,
  override_choice: Option<(&PluginId, &ProviderId)>,
  override_enabled: Option<(&PluginId, bool)>,
  planned: &[(String, Version, fibrae_distribution::PluginManifest)],
) -> Vec<ProviderPreview> {
  let mut candidates: Vec<(PluginId, ProviderCandidate)> = Vec::new();
  for view in views {
    if !affected.contains(&view.plugin_id) {
      continue;
    }
    for candidate in &view.candidates {
      candidates.push((view.plugin_id.clone(), candidate.clone()));
    }
  }
  for (artifact, artifact_version, plugin) in planned {
    if !affected.contains(&plugin.id) {
      continue;
    }
    let Ok(id) = ArtifactId::new(artifact.clone()) else {
      continue;
    };
    let provider_id = ProviderId::dynamic(id, plugin.id.clone());
    if candidates
      .iter()
      .any(|(plugin_id, candidate)| *plugin_id == plugin.id && candidate.id == provider_id)
    {
      continue;
    }
    candidates.push((
      plugin.id.clone(),
      ProviderCandidate {
        id: provider_id,
        artifact_version: artifact_version.clone(),
        node_kind: plugin.node_kind,
        schema: plugin.schema.clone(),
        dependencies: plugin.dependencies.clone(),
        conflicts: plugin.conflicts.clone(),
        update_mode: plugin.update_mode,
      },
    ));
  }
  let mut previews: Vec<ProviderPreview> = Vec::new();
  for plugin_id in affected {
    let plugin_candidates: Vec<&ProviderCandidate> = candidates
      .iter()
      .filter(|(id, _)| id == plugin_id)
      .map(|(_, candidate)| candidate)
      .collect();
    let view = views.iter().find(|view| &view.plugin_id == plugin_id);
    let enabled = override_enabled
      .filter(|(id, _)| *id == plugin_id)
      .map(|(_, enabled)| enabled)
      .unwrap_or_else(|| {
        state
          .enabled
          .get(plugin_id.as_str())
          .copied()
          .unwrap_or(true)
      });
    let chosen = override_choice
      .filter(|(id, _)| *id == plugin_id)
      .map(|(_, provider)| provider.clone())
      .or_else(|| state.choices.get(plugin_id.as_str()).cloned());
    let effective = match &chosen {
      Some(provider)
        if plugin_candidates
          .iter()
          .any(|candidate| &candidate.id == provider) =>
      {
        Some(provider.clone())
      }
      _ => {
        if plugin_candidates.len() == 1 {
          Some(plugin_candidates[0].id.clone())
        } else {
          view.and_then(|view| view.effective_provider.clone())
        }
      }
    };
    for candidate in plugin_candidates {
      previews.push(ProviderPreview {
        plugin_id: plugin_id.clone(),
        provider: candidate.id.clone(),
        artifact_version: candidate.artifact_version.clone(),
        node_kind: candidate.node_kind,
        effective: effective.as_ref() == Some(&candidate.id),
        chosen: chosen.as_ref() == Some(&candidate.id),
        enabled,
      });
    }
  }
  previews.sort_by(|left, right| {
    left
      .plugin_id
      .cmp(&right.plugin_id)
      .then_with(|| left.provider.artifact.cmp(&right.provider.artifact))
      .then_with(|| left.provider.source.cmp(&right.provider.source))
      .then_with(|| left.artifact_version.cmp(&right.artifact_version))
  });
  previews
}
