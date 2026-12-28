//! File-change notifications reported by the watcher.

use std::path::PathBuf;

/// What happened to a changed path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChangeKind {
  /// The path was created.
  Created,
  /// The path's contents or metadata changed.
  Modified,
  /// The path was deleted.
  Deleted,
  /// The path was renamed.
  Renamed {
    /// The old path.
    from: PathBuf,
    /// The new path.
    to: PathBuf,
  },
  /// Events were lost; the named paths must be reconsidered in full.
  Rescan,
}

/// One changed path and what happened to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangedPath {
  /// The path that changed, as reported by the OS watcher.
  pub path: PathBuf,
  /// The kind of change.
  pub kind: ChangeKind,
}

impl ChangedPath {
  /// A changed path with its kind.
  pub fn new(path: impl Into<PathBuf>, kind: ChangeKind) -> Self {
    Self {
      path: path.into(),
      kind,
    }
  }
}

/// A debounced batch of file changes.
///
/// A batch names every path whose change the watcher observed; the session
/// re-reads the configuration from the roots and decides whether the
/// configuration changed semantically.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Change {
  /// Changed paths in the batch, in reporting order.
  pub paths: Vec<ChangedPath>,
}

impl Change {
  /// A batch from changed paths.
  pub fn new(paths: Vec<ChangedPath>) -> Self {
    Self { paths }
  }

  /// A batch with one modified path.
  pub fn modified(path: impl Into<PathBuf>) -> Self {
    Self::new(vec![ChangedPath::new(path, ChangeKind::Modified)])
  }

  /// A batch with one created path.
  pub fn created(path: impl Into<PathBuf>) -> Self {
    Self::new(vec![ChangedPath::new(path, ChangeKind::Created)])
  }

  /// A batch with one deleted path.
  pub fn deleted(path: impl Into<PathBuf>) -> Self {
    Self::new(vec![ChangedPath::new(path, ChangeKind::Deleted)])
  }

  /// A batch with one renamed path.
  pub fn renamed(from: impl Into<PathBuf>, to: impl Into<PathBuf>) -> Self {
    let from = from.into();
    let to = to.into();
    Self::new(vec![ChangedPath {
      path: to.clone(),
      kind: ChangeKind::Renamed { from, to },
    }])
  }

  /// A batch that asks for the given paths to be reconsidered in full.
  pub fn rescan(paths: impl IntoIterator<Item = PathBuf>) -> Self {
    Self::new(
      paths
        .into_iter()
        .map(|path| ChangedPath::new(path, ChangeKind::Rescan))
        .collect(),
    )
  }

  /// Whether the batch names no paths.
  pub fn is_empty(&self) -> bool {
    self.paths.is_empty()
  }

  /// Iterate over the changed paths.
  pub fn iter(&self) -> std::slice::Iter<'_, ChangedPath> {
    self.paths.iter()
  }
}
