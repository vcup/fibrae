//! The configuration session: watcher + recomposition + application.
//!
//! A [`ConfigSession`] composes a configuration from its roots, remembers the
//! last applied composition, and decides what a notification means. On a
//! notification it recomposes from scratch, compares the semantic hash, and
//! calls the applier only when the configuration changed semantically. A
//! failed recomposition or a failed apply leaves the old configuration in
//! place.
//!
//! Notifications are an input: the session accepts a [`Change`] from a
//! [`crate::FileWatcher`] or from any other source, so tests can drive the
//! session deterministically.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fibrae_config::{
  Composition, ConfigError, ConfigurationCandidate, ConfigurationFormat, Diagnostic, Hash,
  PluginRegistry,
};

use crate::change::Change;
use crate::watcher::FileWatcher;

/// An error reported by the host's applier callback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyError {
  message: String,
}

impl ApplyError {
  /// An apply error with a human-readable message.
  pub fn new(message: impl Into<String>) -> Self {
    Self {
      message: message.into(),
    }
  }

  /// The message the applier reported.
  pub fn message(&self) -> &str {
    &self.message
  }
}

impl fmt::Display for ApplyError {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str(&self.message)
  }
}

impl std::error::Error for ApplyError {}

impl From<String> for ApplyError {
  fn from(message: String) -> Self {
    Self::new(message)
  }
}

impl From<&str> for ApplyError {
  fn from(message: &str) -> Self {
    Self::new(message)
  }
}

/// The result of one session notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionOutcome {
  /// The configuration changed semantically and the applier accepted it.
  Applied,
  /// The configuration did not change semantically; nothing was applied.
  Unchanged,
}

/// Why a notification could not be applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionError {
  /// Recomposition failed; the old configuration is kept.
  Compose(ConfigError),
  /// Recomposition produced errors; the old configuration is kept.
  Invalid(Vec<Diagnostic>),
  /// The host rejected the new configuration; the old configuration is kept.
  Apply(ApplyError),
  /// Waiting for the watcher failed; the old configuration is kept.
  Watch(String),
}

impl SessionError {
  /// A stable code for the error class.
  pub fn code(&self) -> &'static str {
    match self {
      Self::Compose(_) => "compose",
      Self::Invalid(_) => "invalid",
      Self::Apply(_) => "apply",
      Self::Watch(_) => "watch",
    }
  }

  /// The diagnostics for an invalid configuration, if any.
  pub fn diagnostics(&self) -> &[Diagnostic] {
    match self {
      Self::Invalid(diagnostics) => diagnostics,
      Self::Compose(_) | Self::Apply(_) | Self::Watch(_) => &[],
    }
  }
}

impl fmt::Display for SessionError {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Compose(error) => write!(formatter, "could not compose the configuration: {error}"),
      Self::Invalid(diagnostics) => {
        write!(
          formatter,
          "the configuration has {} error(s)",
          diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.severity == fibrae_config::Severity::Error)
            .count()
        )
      }
      Self::Apply(error) => write!(formatter, "the host rejected the configuration: {error}"),
      Self::Watch(message) => write!(formatter, "waiting for the file watcher failed: {message}"),
    }
  }
}

impl std::error::Error for SessionError {
  fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
    match self {
      Self::Compose(error) => Some(error),
      Self::Apply(error) => Some(error),
      Self::Invalid(_) | Self::Watch(_) => None,
    }
  }
}

impl From<ConfigError> for SessionError {
  fn from(error: ConfigError) -> Self {
    Self::Compose(error)
  }
}

impl From<ApplyError> for SessionError {
  fn from(error: ApplyError) -> Self {
    Self::Apply(error)
  }
}

/// The applier callback: receives an accepted composition.
type Applier = Box<dyn FnMut(&Composition) -> Result<(), ApplyError>>;

fn push_unique(paths: &mut Vec<PathBuf>, path: &Path) {
  if !paths.iter().any(|seen| seen == path) {
    paths.push(path.to_path_buf());
  }
}

/// A configuration session: a watcher, recomposition, and application.
///
/// The session composes the initial configuration when it is created and
/// records it as the last applied configuration without calling the applier;
/// the host applies the initial configuration itself. Every later
/// notification recomposes from scratch, and the applier is called only when
/// the semantic hash changed. When recomposition or application fails, the
/// old configuration stays in place and the error is returned.
pub struct ConfigSession {
  format: Box<dyn ConfigurationFormat>,
  roots: Vec<PathBuf>,
  registry: PluginRegistry,
  candidate: Box<dyn ConfigurationCandidate>,
  applied: Composition,
  applied_hash: Hash,
  applier: Applier,
}

impl fmt::Debug for ConfigSession {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("ConfigSession")
      .field("roots", &self.roots)
      .field("applied_hash", &self.applied_hash)
      .finish_non_exhaustive()
  }
}

impl ConfigSession {
  /// Start a session over the given roots.
  ///
  /// The initial configuration is composed and validated but not applied:
  /// the caller applies it (or already has). An invalid initial configuration
  /// is an error.
  pub fn new(
    format: impl ConfigurationFormat + 'static,
    roots: Vec<PathBuf>,
    registry: PluginRegistry,
    applier: impl FnMut(&Composition) -> Result<(), ApplyError> + 'static,
  ) -> Result<Self, SessionError> {
    let candidate = format.compose(&roots, &registry)?;
    let composition = candidate.composition().clone();
    if composition.has_errors() {
      return Err(SessionError::Invalid(composition.diagnostics().to_vec()));
    }
    let applied_hash = composition.semantic_hash();
    Ok(Self {
      format: Box::new(format),
      roots,
      registry,
      candidate,
      applied: composition,
      applied_hash,
      applier: Box::new(applier),
    })
  }

  /// The session's roots.
  pub fn roots(&self) -> &[PathBuf] {
    &self.roots
  }

  /// The registry used for composition.
  pub fn registry(&self) -> &PluginRegistry {
    &self.registry
  }

  /// The current candidate's composition.
  pub fn composition(&self) -> &Composition {
    self.candidate.composition()
  }

  /// The last applied configuration.
  pub fn applied(&self) -> &Composition {
    &self.applied
  }

  /// The semantic hash of the last applied configuration.
  pub fn applied_hash(&self) -> Hash {
    self.applied_hash
  }

  /// The paths the session's configuration can be read from: the roots and
  /// the directories of every file in the current source set, in order and
  /// deduplicated.
  pub fn watched_paths(&self) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = self.roots.clone();
    for file in &self.candidate.composition().source_set().files {
      if let Some(parent) = file
        .path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
      {
        push_unique(&mut paths, parent);
      }
    }
    paths
  }

  /// Start a watcher over the paths this session's configuration can change
  /// through.
  pub fn watcher(&self) -> notify::Result<FileWatcher> {
    FileWatcher::new(&self.watched_paths())
  }

  /// Start a watcher with an explicit debounce window.
  pub fn watcher_with_debounce(&self, debounce: Duration) -> notify::Result<FileWatcher> {
    FileWatcher::with_debounce(&self.watched_paths(), debounce)
  }

  /// Handle one change notification.
  ///
  /// An empty notification does nothing. Otherwise the configuration is
  /// recomposed from scratch. When the new composition has errors, or its
  /// semantic hash equals the last applied hash, nothing is applied; the old
  /// configuration stays in place. When the semantic hash changed, the
  /// applier is called: on success the new composition becomes the current
  /// one, on failure the old composition and hash stay in place.
  pub fn handle_change(&mut self, change: &Change) -> Result<SessionOutcome, SessionError> {
    if change.is_empty() {
      return Ok(SessionOutcome::Unchanged);
    }
    let candidate = match self.format.compose(&self.roots, &self.registry) {
      Ok(candidate) => candidate,
      Err(error) => return Err(SessionError::Compose(error)),
    };
    if candidate.composition().has_errors() {
      return Err(SessionError::Invalid(
        candidate.composition().diagnostics().to_vec(),
      ));
    }
    let next = candidate.composition().clone();
    let hash = next.semantic_hash();
    if hash == self.applied_hash {
      // The configuration is semantically unchanged: keep the candidate
      // current so the next edit is judged against the edited files, but do
      // not call the applier.
      self.candidate = candidate;
      self.applied = next;
      return Ok(SessionOutcome::Unchanged);
    }
    if let Err(error) = (self.applier)(&next) {
      return Err(SessionError::Apply(error));
    }
    self.candidate = candidate;
    self.applied = next;
    self.applied_hash = hash;
    Ok(SessionOutcome::Applied)
  }

  /// Handle one change notification (alias for [`Self::handle_change`]).
  pub fn notify(&mut self, change: &Change) -> Result<SessionOutcome, SessionError> {
    self.handle_change(change)
  }

  /// Wait for the watcher's next change and handle it.
  ///
  /// Returns `Ok(None)` when nothing changed before the timeout. Otherwise the
  /// change is handled and the outcome is returned; a change that could not
  /// be applied is an error and leaves the old configuration in place.
  pub fn handle_watcher(
    &mut self,
    watcher: &FileWatcher,
    timeout: Duration,
  ) -> Result<Option<SessionOutcome>, SessionError> {
    let Some(change) = watcher
      .next_change(timeout)
      .map_err(|error| SessionError::Watch(error.to_string()))?
    else {
      return Ok(None);
    };
    self.handle_change(&change).map(Some)
  }

  /// Re-read the configuration files and handle a change naming the roots.
  ///
  /// This is the seam for a host that learns about changes from another
  /// source.
  pub fn refresh(&mut self) -> Result<SessionOutcome, SessionError> {
    let change = Change::rescan(self.roots.clone());
    self.handle_change(&change)
  }

  /// Whether `path` is one of the session's roots.
  pub fn is_root(&self, path: &Path) -> bool {
    self.roots.iter().any(|root| root == path)
  }
}
