//! Configuration facade: a composed candidate plus apply/save bookkeeping.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use fibrae_config::{
  Composition, ConfigError, ConfigurationCandidate, ConfigurationFormat, DeclarationChain,
  Diagnostic, EffectiveConfiguration, PluginId, RawEdit, SemanticDiff, SourceSet, StructuredEdit,
};

/// A composed configuration candidate owned by the caller.
///
/// Editing methods mutate the candidate in memory; nothing is written until
/// [`Configuration::save`] is called through the manager.
pub struct Configuration {
  candidate: Box<dyn ConfigurationCandidate>,
}

impl std::fmt::Debug for Configuration {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter
      .debug_struct("Configuration")
      .field("roots", &self.candidate.roots())
      .field(
        "semantic_hash",
        &self.candidate.composition().semantic_hash(),
      )
      .finish_non_exhaustive()
  }
}

impl Configuration {
  pub(crate) fn new(candidate: Box<dyn ConfigurationCandidate>) -> Self {
    Self { candidate }
  }

  /// The current composition.
  pub fn composition(&self) -> &Composition {
    self.candidate.composition()
  }

  /// The ordered root files.
  pub fn roots(&self) -> &[PathBuf] {
    self.candidate.roots()
  }

  /// The source set of the composition.
  pub fn source_set(&self) -> &SourceSet {
    self.candidate.composition().source_set()
  }

  /// The source-set hash.
  pub fn source_set_hash(&self) -> fibrae_config::Hash {
    self.candidate.composition().source_set_hash()
  }

  /// The semantic hash.
  pub fn semantic_hash(&self) -> fibrae_config::Hash {
    self.candidate.composition().semantic_hash()
  }

  /// Configuration diagnostics.
  pub fn validate(&self) -> Vec<Diagnostic> {
    self.candidate.composition().diagnostics().to_vec()
  }

  /// Declaration chains.
  pub fn declaration_chains(&self) -> Vec<DeclarationChain> {
    self.candidate.composition().declaration_chains().to_vec()
  }

  /// Effective configuration for one plugin. Values are masked unless
  /// `reveal` is true.
  pub fn effective_configuration(
    &self,
    plugin_id: &PluginId,
    reveal: bool,
  ) -> Result<EffectiveConfiguration, ConfigError> {
    self
      .candidate
      .composition()
      .effective_configuration(plugin_id, reveal)
  }

  /// Read a file as raw text, masking secrets unless `reveal` is true.
  pub fn read_raw(&self, file: &Path, reveal: bool) -> Result<String, ConfigError> {
    self.candidate.read_raw(file, reveal)
  }

  /// Apply a structured edit in memory.
  pub fn apply_structured(&mut self, edit: StructuredEdit) -> Result<SemanticDiff, ConfigError> {
    self.candidate.apply_structured(edit)
  }

  /// Apply a raw edit in memory.
  pub fn apply_raw(&mut self, edit: RawEdit) -> Result<SemanticDiff, ConfigError> {
    self.candidate.apply_raw(edit)
  }

  /// Re-read the root files and recompose.
  pub fn recompose(&mut self) -> Result<(), ConfigError> {
    self.candidate.recompose()
  }

  /// Write the candidate through the format adapter. This bypasses the
  /// manager's applied-hash check; hosts should call
  /// [`crate::Manager::save_configuration`].
  pub fn save(&mut self) -> Result<(), ConfigError> {
    self.candidate.save()
  }
}

/// Manager-owned state for the configuration facade.
#[derive(Clone, Default)]
pub(crate) struct ConfigurationState {
  pub applied: Option<AppliedConfiguration>,
  pub applied_hash: Option<fibrae_config::Hash>,
  pub saved_hash: Option<fibrae_config::Hash>,
  pub unsaved: bool,
}

impl std::fmt::Debug for ConfigurationState {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter
      .debug_struct("ConfigurationState")
      .field("applied_hash", &self.applied_hash)
      .field("saved_hash", &self.saved_hash)
      .field("unsaved", &self.unsaved)
      .finish_non_exhaustive()
  }
}

impl ConfigurationState {
  pub(crate) fn new(
    applied: Option<AppliedConfiguration>,
    applied_hash: Option<fibrae_config::Hash>,
    saved_hash: Option<fibrae_config::Hash>,
  ) -> Self {
    let unsaved = applied_hash != saved_hash;
    Self {
      applied,
      applied_hash,
      saved_hash,
      unsaved,
    }
  }
}

/// Configuration format setup supplied by the host.
pub struct ConfigSetup {
  /// Format adapter that reads roots and composes them against the registry.
  pub format: std::sync::Arc<dyn ConfigurationFormat>,
  /// Ordered root files.
  pub roots: Vec<PathBuf>,
}

impl std::fmt::Debug for ConfigSetup {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter
      .debug_struct("ConfigSetup")
      .field("roots", &self.roots)
      .finish_non_exhaustive()
  }
}

/// The last applied configuration, kept for views and runtime reconciliation.
#[derive(Clone)]
pub(crate) struct AppliedConfiguration {
  pub composition: Composition,
  pub roots: Vec<PathBuf>,
  pub source_set_hash: fibrae_config::Hash,
  pub semantic_hash: fibrae_config::Hash,
  pub diagnostics: Vec<Diagnostic>,
}

impl std::fmt::Debug for AppliedConfiguration {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter
      .debug_struct("AppliedConfiguration")
      .field("semantic_hash", &self.semantic_hash)
      .finish_non_exhaustive()
  }
}

impl AppliedConfiguration {
  pub(crate) fn from_composition(composition: Composition, roots: Vec<PathBuf>) -> Self {
    Self {
      source_set_hash: composition.source_set_hash(),
      semantic_hash: composition.semantic_hash(),
      diagnostics: composition.diagnostics().to_vec(),
      composition,
      roots,
    }
  }

  /// Masked effective configuration for every plugin ID that resolves.
  pub(crate) fn effective_masked(&self) -> BTreeMap<PluginId, EffectiveConfiguration> {
    let mut effective = BTreeMap::new();
    for plugin_id in self.composition.registry().ids() {
      if let Ok(value) = self.composition.effective_configuration(plugin_id, false) {
        effective.insert(plugin_id.clone(), value);
      }
    }
    effective
  }
}

/// Empty source-set hash used when no configuration format is configured.
pub(crate) fn empty_hash() -> fibrae_config::Hash {
  fibrae_config::Hash::of_bytes(b"")
}

/// Whether a composition has a non-plugin error diagnostic.
pub(crate) fn has_global_error(composition: &Composition) -> bool {
  composition.diagnostics().iter().any(|diagnostic| {
    diagnostic.severity == fibrae_config::Severity::Error && diagnostic.plugin_id.is_none()
  })
}
