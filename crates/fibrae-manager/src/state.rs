//! Durable manager state, recovery journal, backup, and state locking.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::path::Path;

use fibrae_loader::ProviderId;
use serde::{Deserialize, Serialize};

use crate::errors::ManagerError;
use crate::types::{HISTORY_LIMIT, HistoryEntry};

/// Durable manager state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
  /// Monotonic state revision.
  pub revision: u64,
  /// Selected version per artifact ID.
  #[serde(default)]
  pub selected: BTreeMap<String, String>,
  /// Previous selected version per artifact ID.
  #[serde(default)]
  pub previous: BTreeMap<String, String>,
  /// Persisted provider choice per plugin ID.
  #[serde(default)]
  pub choices: BTreeMap<String, ProviderId>,
  /// Plugin enablement; absent means enabled.
  #[serde(default)]
  pub enabled: BTreeMap<String, bool>,
  /// Bounded operation history.
  #[serde(default)]
  pub history: Vec<HistoryEntry>,
}

/// Recovery journal: operation and target only, never configuration values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Journal {
  /// Operation code.
  pub operation: String,
  /// Affected artifact or plugin ID.
  pub target: String,
}

/// Drop the oldest history entries beyond [`HISTORY_LIMIT`].
pub(crate) fn trim_history(history: &mut Vec<HistoryEntry>) {
  let excess = history.len().saturating_sub(HISTORY_LIMIT);
  if excess > 0 {
    history.drain(..excess);
  }
}

/// Load durable state, refusing to guess when the current file is missing or
/// damaged.
///
/// A damaged state file always reports recovery required: the manager never
/// overwrites it or guesses what it held. Invalid persisted content, such as
/// an unparseable plugin ID, is reported as corrupt state when it is used.
pub(crate) fn load_state(root: &Path) -> Result<State, ManagerError> {
  let path = root.join(STATE_FILE);
  let backup = root.join(STATE_BACKUP_FILE);
  match fs::read(&path) {
    Ok(bytes) => {
      let mut state: State = match serde_json::from_slice(&bytes) {
        Ok(state) => state,
        Err(error) => {
          if backup.exists() {
            return Err(ManagerError::RecoveryRequired(format!(
              "{}: {error}; a backup is available at {}",
              path.display(),
              backup.display()
            )));
          }
          return Err(ManagerError::RecoveryRequired(format!(
            "{}: {error}; no backup is available",
            path.display()
          )));
        }
      };
      trim_history(&mut state.history);
      Ok(state)
    }
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
      if backup.exists() {
        return Err(ManagerError::RecoveryRequired(format!(
          "{} is missing; a backup is available at {}",
          path.display(),
          backup.display()
        )));
      }
      Ok(State::default())
    }
    Err(error) => Err(ManagerError::Io(error.to_string())),
  }
}

/// Write durable state atomically, keeping the previous file as a backup.
pub(crate) fn write_state(root: &Path, state: &State) -> Result<(), ManagerError> {
  let path = root.join(STATE_FILE);
  let bytes =
    serde_json::to_vec_pretty(state).map_err(|error| ManagerError::Io(error.to_string()))?;
  if path.exists() {
    let previous = fs::read(&path).map_err(io_error)?;
    write_atomic_file(
      &root.join(STATE_BACKUP_TMP),
      &root.join(STATE_BACKUP_FILE),
      &previous,
    )?;
  }
  write_atomic_file(&root.join(STATE_TMP), &path, &bytes)
}

/// Write durable state atomically without touching the backup.
///
/// Recovery uses this so a damaged state file is never copied over the
/// backup it is being restored from.
pub(crate) fn write_state_only(root: &Path, state: &State) -> Result<(), ManagerError> {
  let path = root.join(STATE_FILE);
  let bytes =
    serde_json::to_vec_pretty(state).map_err(|error| ManagerError::Io(error.to_string()))?;
  write_atomic_file(&root.join(STATE_TMP), &path, &bytes)
}

/// Copy the current state into the backup slot before a journaled change.
///
/// The journal records only the operation and target, so recovery restores
/// this backup. Writing it before the journal means an interrupted operation
/// always has the state it started from available.
pub(crate) fn write_backup(root: &Path, state: &State) -> Result<(), ManagerError> {
  let bytes =
    serde_json::to_vec_pretty(state).map_err(|error| ManagerError::Io(error.to_string()))?;
  write_atomic_file(
    &root.join(STATE_BACKUP_TMP),
    &root.join(STATE_BACKUP_FILE),
    &bytes,
  )
}

/// Read the backup state file, if present and valid.
pub(crate) fn load_backup_state(root: &Path) -> Result<State, ManagerError> {
  let backup = root.join(STATE_BACKUP_FILE);
  let bytes = fs::read(&backup).map_err(|error| {
    ManagerError::RecoveryRequired(format!(
      "{}: {error}; the backup is required to recover",
      backup.display()
    ))
  })?;
  let mut state: State = serde_json::from_slice(&bytes)
    .map_err(|error| ManagerError::RecoveryRequired(format!("{}: {error}", backup.display())))?;
  trim_history(&mut state.history);
  Ok(state)
}

/// Read the recovery journal. A damaged journal is never discarded.
pub(crate) fn read_journal(root: &Path) -> Result<Option<Journal>, ManagerError> {
  let path = root.join(JOURNAL_FILE);
  match fs::read(&path) {
    Ok(bytes) => {
      let journal: Journal = serde_json::from_slice(&bytes).map_err(|error| {
        ManagerError::RecoveryRequired(format!(
          "{}: {error}; inspect or remove the journal before opening the manager",
          path.display()
        ))
      })?;
      Ok(Some(journal))
    }
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
    Err(error) => Err(io_error(error)),
  }
}

/// Write the recovery journal atomically.
pub(crate) fn write_journal(root: &Path, journal: &Journal) -> Result<(), ManagerError> {
  let bytes =
    serde_json::to_vec_pretty(journal).map_err(|error| ManagerError::Io(error.to_string()))?;
  write_atomic_file(&root.join(JOURNAL_TMP), &root.join(JOURNAL_FILE), &bytes)
}

/// Remove the recovery journal, if present.
pub(crate) fn remove_journal(root: &Path) -> Result<(), ManagerError> {
  let path = root.join(JOURNAL_FILE);
  match fs::remove_file(&path) {
    Ok(()) => Ok(()),
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
    Err(error) => Err(io_error(error)),
  }
}

/// A history entry for a recovered journal.
pub(crate) fn recovery_entry(journal: &Journal) -> HistoryEntry {
  HistoryEntry {
    operation: "recover".to_owned(),
    id: journal.target.clone(),
    version: None,
    succeeded: true,
    error_code: None,
    signer: None,
    payload_digest: None,
  }
}

/// A cross-manager file lock guarding durable state.
pub(crate) struct StateLock {
  file: File,
}

impl StateLock {
  /// Try to take the lock; a held lock reports `Busy`.
  pub(crate) fn acquire(root: &Path) -> Result<Self, ManagerError> {
    let path = root.join("manager.lock");
    let file = OpenOptions::new()
      .create(true)
      .truncate(false)
      .write(true)
      .open(&path)
      .map_err(io_error)?;
    match file.try_lock() {
      Ok(()) => Ok(Self { file }),
      Err(std::fs::TryLockError::WouldBlock) => Err(ManagerError::Busy),
      Err(std::fs::TryLockError::Error(error)) => Err(io_error(error)),
    }
  }
}

impl Drop for StateLock {
  fn drop(&mut self) {
    let _ = self.file.unlock();
  }
}

fn io_error(error: std::io::Error) -> ManagerError {
  ManagerError::Io(error.to_string())
}

fn write_atomic_file(
  temporary: &Path,
  destination: &Path,
  bytes: &[u8],
) -> Result<(), ManagerError> {
  fs::write(temporary, bytes).map_err(io_error)?;
  File::open(temporary)
    .and_then(|file| file.sync_all())
    .map_err(io_error)?;
  fs::rename(temporary, destination).map_err(io_error)
}

pub(crate) const STATE_FILE: &str = "state.json";
pub(crate) const STATE_BACKUP_FILE: &str = "state.json.bak";
const STATE_BACKUP_TMP: &str = "state.json.bak.tmp";
const STATE_TMP: &str = "state.json.tmp";
pub(crate) const JOURNAL_FILE: &str = "journal.json";
const JOURNAL_TMP: &str = "journal.json.tmp";
