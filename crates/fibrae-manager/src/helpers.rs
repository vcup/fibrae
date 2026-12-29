//! Pure helpers: manifest resolution, conflict checks, reverse dependents,
//! fingerprinting, and conversions between loader and configuration types.

use std::collections::{BTreeMap, BTreeSet};

use fibrae_abi::ArtifactId;
use fibrae_config::{Diagnostic, Hash, PluginRegistry, SemanticHasher};
use fibrae_distribution::{Candidate, InstalledPackage, Manifest, ResolutionError};
use fibrae_loader::{
  EffectiveConfigurations, LoaderDiagnostic, PluginConfigInput, PluginOutcome, PluginView,
  ProviderId, generic_from_effective,
};
use semver::Version;

use crate::config::AppliedConfiguration;
use crate::errors::ManagerError;
use crate::state::State;
use crate::types::PluginChange;

/// Convert a loader diagnostic into a configuration diagnostic.
pub(crate) fn loader_diagnostic(diagnostic: &LoaderDiagnostic) -> Diagnostic {
  Diagnostic {
    code: diagnostic.code.clone(),
    message: diagnostic.message.clone(),
    file: None,
    span: None,
    path: fibrae_config::ConfigPath::empty(),
    plugin_id: diagnostic.plugin_id.clone(),
    severity: diagnostic.severity,
  }
}

/// Convert loader diagnostics into configuration diagnostics.
pub(crate) fn loader_diagnostics(diagnostics: &[LoaderDiagnostic]) -> Vec<Diagnostic> {
  diagnostics.iter().map(loader_diagnostic).collect()
}

/// The registry used to compose configuration for a selected set.
///
/// The loader registry only carries a schema for a plugin whose effective
/// provider is already resolved. A newly selected artifact is not resolved
/// until reconcile, so its plugin registrations are added here from the
/// installed manifests. Existing entries with a schema are left untouched.
pub(crate) fn compose_registry(
  base: &PluginRegistry,
  installed: &[InstalledPackage],
  selected: &BTreeMap<String, String>,
) -> PluginRegistry {
  let mut registry = base.clone();
  for (id, version) in selected {
    let Some(record) = installed
      .iter()
      .find(|record| record.manifest.id == *id && record.manifest.version.to_string() == *version)
    else {
      continue;
    };
    for plugin in &record.manifest.plugins {
      if registry.schema(&plugin.id).is_some() {
        continue;
      }
      let registration = fibrae_config::PluginRegistration {
        id: plugin.id.clone(),
        node_kind: Some(plugin.node_kind),
        schema: Some(plugin.schema.clone()),
        dependencies: plugin.dependencies.clone(),
        conflicts: plugin.conflicts.clone(),
      };
      let _ = registry.register(registration);
    }
  }
  registry
}

/// Build per-plugin configuration inputs for the loader from an applied
/// composition. Raw values are passed to the loader only; nothing here is
/// persisted or exposed in views.
///
/// Opaque nodes naming an unprovided plugin ID are passed with no value so the
/// loader reports them as NotLoaded(Missing). Configuration stays portable
/// across installations: a plugin ID named by configuration has a plugin view
/// even when no artifact provides it.
pub(crate) fn configuration_inputs(
  applied: Option<&AppliedConfiguration>,
) -> EffectiveConfigurations {
  let mut inputs = EffectiveConfigurations::new();
  let Some(applied) = applied else {
    return inputs;
  };
  for plugin_id in applied.composition.registry().ids() {
    match applied.composition.effective_configuration(plugin_id, true) {
      Ok(effective) => {
        inputs.insert(
          plugin_id.clone(),
          PluginConfigInput::Value(generic_from_effective(&effective)),
        );
      }
      Err(fibrae_config::ConfigError::Validation(_)) => {
        inputs.insert(plugin_id.clone(), PluginConfigInput::Invalid);
      }
      Err(_) => {}
    }
  }
  for plugin_id in applied.composition.missing_plugins() {
    inputs
      .entry(plugin_id.clone())
      .or_insert(PluginConfigInput::Value(fibrae_abi::GenericValue::Null));
  }
  inputs
}

/// Compute the transient fingerprint of durable state plus the applied
/// configuration semantic hash.
pub(crate) fn compute_fingerprint(state: &State, applied_hash: Option<Hash>) -> String {
  let mut hasher = SemanticHasher::new();
  hasher.string("fingerprint");
  hasher.integer(state.revision);
  hasher.string("selected");
  for (id, version) in &state.selected {
    hasher.string(id);
    hasher.string(version);
  }
  hasher.string("choices");
  for (plugin_id, provider) in &state.choices {
    hasher.string(plugin_id);
    hasher.string(provider.artifact.as_str());
    hasher.string(provider.plugin_id.as_str());
    hasher.string(provider_source_tag(provider));
  }
  hasher.string("enabled");
  for (plugin_id, enabled) in &state.enabled {
    hasher.string(plugin_id);
    hasher.string(if *enabled { "true" } else { "false" });
  }
  hasher.string("configuration");
  match applied_hash {
    Some(hash) => hasher.string(&hash.to_hex()),
    None => hasher.string("none"),
  };
  hasher.finish().to_hex()
}

fn provider_source_tag(provider: &ProviderId) -> &'static str {
  match provider.source {
    fibrae_loader::ProviderSource::Builtin => "builtin",
    fibrae_loader::ProviderSource::Dynamic => "dynamic",
  }
}

/// Derive plugin-level changes from loader outcomes and current views.
pub(crate) fn plugin_changes(
  outcomes: &[PluginOutcome],
  views: &[PluginView],
  enabled: &BTreeMap<String, bool>,
) -> Vec<PluginChange> {
  outcomes
    .iter()
    .map(|outcome| {
      let view = views
        .iter()
        .find(|view| view.plugin_id == outcome.plugin_id);
      PluginChange {
        plugin_id: outcome.plugin_id.clone(),
        action: outcome.action,
        status: outcome.status,
        effective_provider: view.and_then(|view| view.effective_provider.clone()),
        enabled: view.map_or_else(
          || {
            enabled
              .get(outcome.plugin_id.as_str())
              .copied()
              .unwrap_or(true)
          },
          |view| view.enabled,
        ),
      }
    })
    .collect()
}

/// Manifests available for resolution: source candidates plus installed
/// records. Differing duplicates for the same ID and version are kept so
/// resolution reports ambiguity; identical duplicates collapse.
pub(crate) fn candidate_manifests(
  candidates: &[Candidate],
  installed: &[InstalledPackage],
) -> Vec<Manifest> {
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
        if !existing.contains(&record.manifest) {
          existing.push(record.manifest.clone());
        }
      }
      None => {
        manifests.insert(key, vec![record.manifest.clone()]);
      }
    }
  }
  manifests.into_values().flatten().collect()
}

/// Installed manifests in preference order: the selected version first, then
/// every other installed version, newest first.
pub(crate) fn preferred_manifests(state: &State, installed: &[InstalledPackage]) -> Vec<Manifest> {
  let mut ordered: Vec<&InstalledPackage> = installed.iter().collect();
  ordered.sort_by(|left, right| {
    let left_selected =
      state.selected.get(&left.manifest.id) == Some(&left.manifest.version.to_string());
    let right_selected =
      state.selected.get(&right.manifest.id) == Some(&right.manifest.version.to_string());
    right_selected
      .cmp(&left_selected)
      .then_with(|| right.manifest.version.cmp(&left.manifest.version))
      .then_with(|| left.manifest.id.cmp(&right.manifest.id))
  });
  ordered
    .into_iter()
    .map(|record| record.manifest.clone())
    .collect()
}

/// Check declared conflicts among resolved manifests and against installed
/// packages that are not being replaced.
pub(crate) fn check_conflicts(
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

/// Select the highest matching source candidate for an artifact ID.
pub(crate) fn select_candidate(
  candidates: &[Candidate],
  id: &str,
  version: Option<&str>,
) -> Result<(Manifest, Option<std::path::PathBuf>), ManagerError> {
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

/// Select the highest matching candidate among a set.
pub(crate) fn select_matching(
  matching: &[Candidate],
  id: &str,
  version: Option<&str>,
) -> Result<(Manifest, Option<std::path::PathBuf>), ManagerError> {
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

/// Reverse dependents of a target artifact, in reverse topological order:
/// leaves first, so a cascade removes dependents before what they depend on.
pub(crate) fn reverse_dependents(installed: &[InstalledPackage], target: &str) -> Vec<String> {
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
        !reverse
          .get(*candidate)
          .is_some_and(|dependents| dependents.iter().any(|other| remaining.contains(other)))
      })
      .copied();
    let Some(next) = next else {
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

/// Parse an artifact ID into the ABI identity type.
pub(crate) fn artifact_id(id: &str) -> Result<ArtifactId, ManagerError> {
  ArtifactId::new(id.to_owned()).map_err(|error| ManagerError::InvalidRequest(error.to_string()))
}

/// Parse a version string.
pub(crate) fn version(text: &str) -> Result<Version, ManagerError> {
  text
    .parse::<Version>()
    .map_err(|error| ManagerError::InvalidRequest(error.to_string()))
}
