//! OS file-change notifications without configuration parsing.
//!
//! A [`FileWatcher`] watches root files and the directories that can hold
//! included files. Each watched directory is observed recursively, so a file
//! added to a wildcard include directory is reported without re-arming the
//! watcher. Events are debounced into [`Change`] batches: a burst of writes
//! from one save becomes one batch.
//!
//! The watcher never reads or parses configuration files. It reports which
//! paths changed and how; [`crate::ConfigSession`] decides what that means.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use notify::event::{ModifyKind, RenameMode};
use notify::{
  Config, Event, EventKind, EventKindMask, PathOp, RecommendedWatcher, RecursiveMode, Watcher,
};

use crate::change::{Change, ChangeKind, ChangedPath};

/// How long to wait after the last event before reporting a batch.
pub const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(80);

/// A running OS file watcher.
///
/// The watcher owns the platform notification handle and a debounced event
/// queue. Dropping it stops watching.
pub struct FileWatcher {
  watcher: RecommendedWatcher,
  roots: Vec<PathBuf>,
  canonical_roots: Vec<PathBuf>,
  watched_dirs: Vec<(PathBuf, bool)>,
  events: Receiver<notify::Result<Event>>,
  debounce: Duration,
}

impl std::fmt::Debug for FileWatcher {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter
      .debug_struct("FileWatcher")
      .field("paths", &self.roots)
      .field("watched_dirs", &self.watched_dirs)
      .field("debounce", &self.debounce)
      .finish()
  }
}

impl FileWatcher {
  /// Watch the given files and directories with the default debounce window.
  pub fn new(paths: &[PathBuf]) -> notify::Result<Self> {
    Self::with_debounce(paths, DEFAULT_DEBOUNCE)
  }

  /// Watch the given files and directories with an explicit debounce window.
  ///
  /// A file is watched through its directory tree; a directory is watched
  /// recursively. A path whose parent does not exist yet is watched through
  /// its nearest existing ancestor.
  pub fn with_debounce(paths: &[PathBuf], debounce: Duration) -> notify::Result<Self> {
    let roots = absolutize(paths);
    let (sender, events) = mpsc::channel();
    // Only creation, removal, and modification events: access events would
    // make the session's own read of the configuration look like an edit.
    let config = Config::default().with_event_kinds(EventKindMask::CORE);
    let mut watcher = RecommendedWatcher::new(
      move |event: notify::Result<Event>| {
        // A backend error is not fatal: the watcher keeps running and the
        // session can still recompose on the next change.
        let _ = sender.send(event);
      },
      config,
    )?;
    let watched_dirs = collect_watch_dirs(&roots);
    for (dir, recursive) in &watched_dirs {
      watcher.watch(dir, recursive_mode(*recursive))?;
    }
    Ok(Self {
      watcher,
      canonical_roots: canonical_roots(&roots),
      roots,
      watched_dirs,
      events,
      debounce,
    })
  }

  /// The input paths this watcher was created for.
  pub fn paths(&self) -> &[PathBuf] {
    &self.roots
  }

  /// The debounce window.
  pub fn debounce(&self) -> Duration {
    self.debounce
  }

  /// Wait up to `timeout` for a debounced change batch.
  ///
  /// Returns `Ok(None)` when nothing relevant changed before the timeout. A
  /// batch is reported once the debounce window has passed since its last
  /// event, so a burst of writes from one save is reported as one batch. The
  /// wait is bounded by `timeout` from entry, even while events keep arriving.
  pub fn next_change(&self, timeout: Duration) -> notify::Result<Option<Change>> {
    let deadline = Instant::now() + timeout;
    let mut changed: Vec<ChangedPath> = Vec::new();
    let mut last_event: Option<Instant> = None;
    loop {
      let now = Instant::now();
      if now >= deadline {
        break;
      }
      let wait = match last_event {
        Some(at) => {
          let quiet_until = at + self.debounce;
          if now >= quiet_until {
            break;
          }
          (quiet_until - now).min(deadline - now)
        }
        None => deadline - now,
      };
      match self.events.recv_timeout(wait) {
        Ok(Ok(event)) => {
          let entries = self.translate(&event);
          if entries.is_empty() {
            continue;
          }
          for entry in entries {
            push_entry(&mut changed, entry);
          }
          last_event = Some(Instant::now());
        }
        // A backend error is not fatal; the watcher keeps running.
        Ok(Err(_)) => continue,
        Err(RecvTimeoutError::Timeout) => {
          if last_event.is_some() {
            // The quiet window elapsed: report the batch.
            break;
          }
        }
        Err(RecvTimeoutError::Disconnected) => {
          return Err(notify::Error::generic("the file watcher stopped"));
        }
      }
    }
    if changed.is_empty() {
      Ok(None)
    } else {
      Ok(Some(Change::new(changed)))
    }
  }

  /// Replace the watched paths, re-arming the platform watches.
  ///
  /// Watches for paths no longer wanted are removed and new paths are
  /// watched. The input list is only replaced when every operation succeeds;
  /// on failure the watcher resynchronizes its bookkeeping with the platform
  /// watches that are actually installed and returns the error.
  #[expect(
    clippy::result_large_err,
    reason = "match notify::Watcher::update_paths without changing the batch error type"
  )]
  pub fn update_paths(&mut self, paths: &[PathBuf]) -> Result<(), notify::UpdatePathsError> {
    let roots = absolutize(paths);
    let new_dirs = collect_watch_dirs(&roots);
    let actual: Vec<(PathBuf, bool)> = match self.watcher.watched_paths() {
      Ok(watched) => watched
        .into_iter()
        .map(|watched| {
          let recursive = watched.recursive_mode == RecursiveMode::Recursive;
          (watched.path, recursive)
        })
        .collect(),
      Err(error) => return Err(notify::UpdatePathsError::new(error, None, Vec::new())),
    };
    let mut ops: Vec<PathOp> = Vec::new();
    for (dir, _) in &actual {
      if !new_dirs.iter().any(|(wanted, _)| wanted == dir) && dir.is_dir() {
        ops.push(PathOp::unwatch(dir.clone()));
      }
    }
    for (dir, recursive) in &new_dirs {
      match actual.iter().find(|(seen, _)| seen == dir) {
        Some((_, seen_recursive)) if seen_recursive == recursive => {}
        Some(_) => {
          ops.push(PathOp::unwatch(dir.clone()));
          ops.push(watch_op(dir, *recursive));
        }
        None => ops.push(watch_op(dir, *recursive)),
      }
    }
    if ops.is_empty() {
      self.adopt(&roots, new_dirs);
      return Ok(());
    }
    match self.watcher.update_paths(ops) {
      Ok(()) => {
        self.adopt(&roots, new_dirs);
        Ok(())
      }
      Err(error) => {
        // The batch may have applied a prefix of its operations. Keep the
        // bookkeeping aligned with the watches the platform reports.
        if let Ok(watched) = self.watcher.watched_paths() {
          self.watched_dirs = watched
            .into_iter()
            .map(|watched| {
              let recursive = watched.recursive_mode == RecursiveMode::Recursive;
              (watched.path, recursive)
            })
            .collect();
        }
        Err(error)
      }
    }
  }

  fn adopt(&mut self, roots: &[PathBuf], dirs: Vec<(PathBuf, bool)>) {
    self.canonical_roots = canonical_roots(roots);
    self.roots = roots.to_vec();
    self.watched_dirs = dirs;
  }

  /// Map one platform event to changed paths, or nothing when it is
  /// irrelevant to the watched configuration.
  fn translate(&self, event: &Event) -> Vec<ChangedPath> {
    if event.need_rescan() {
      return self.rescan_entries();
    }
    match event.kind {
      EventKind::Create(_) => self.created_entries(&event.paths),
      EventKind::Remove(_) => self.deleted_entries(&event.paths),
      EventKind::Modify(ModifyKind::Name(mode)) => self.renamed_entries(mode, &event.paths),
      EventKind::Modify(_) => self.modified_entries(&event.paths),
      // Access events are excluded by the event mask, and meta-events carry
      // no paths to reconsider unless they request a rescan.
      EventKind::Access(_) | EventKind::Any | EventKind::Other => Vec::new(),
    }
  }

  fn created_entries(&self, paths: &[PathBuf]) -> Vec<ChangedPath> {
    paths
      .iter()
      .filter(|path| self.touches(path))
      .map(|path| ChangedPath::new(path.clone(), ChangeKind::Created))
      .collect()
  }

  fn deleted_entries(&self, paths: &[PathBuf]) -> Vec<ChangedPath> {
    paths
      .iter()
      .filter(|path| self.touches(path))
      .map(|path| ChangedPath::new(path.clone(), ChangeKind::Deleted))
      .collect()
  }

  fn modified_entries(&self, paths: &[PathBuf]) -> Vec<ChangedPath> {
    paths
      .iter()
      .filter(|path| self.touches(path))
      .map(|path| ChangedPath::new(path.clone(), ChangeKind::Modified))
      .collect()
  }

  fn renamed_entries(&self, mode: RenameMode, paths: &[PathBuf]) -> Vec<ChangedPath> {
    match mode {
      RenameMode::From => self.deleted_entries(paths),
      RenameMode::To => self.created_entries(paths),
      RenameMode::Both | RenameMode::Any | RenameMode::Other => {
        let Some((from, to)) = paths.split_first() else {
          return Vec::new();
        };
        let Some(to) = to.first() else {
          // A rename with only one known path is a modification.
          return self.modified_entries(paths);
        };
        let from_touched = self.touches(from);
        let to_touched = self.touches(to);
        match (from_touched, to_touched) {
          (true, true) => vec![ChangedPath {
            path: to.clone(),
            kind: ChangeKind::Renamed {
              from: from.clone(),
              to: to.clone(),
            },
          }],
          (true, false) => vec![ChangedPath::new(from.clone(), ChangeKind::Deleted)],
          (false, true) => vec![ChangedPath::new(to.clone(), ChangeKind::Created)],
          (false, false) => Vec::new(),
        }
      }
    }
  }

  fn rescan_entries(&self) -> Vec<ChangedPath> {
    let mut paths: Vec<PathBuf> = Vec::new();
    for path in self
      .roots
      .iter()
      .chain(self.watched_dirs.iter().map(|(dir, _)| dir))
    {
      if !paths.contains(path) {
        paths.push(path.clone());
      }
    }
    paths
      .into_iter()
      .map(|path| ChangedPath::new(path, ChangeKind::Rescan))
      .collect()
  }

  /// Whether an event path may affect the watched configuration: an input
  /// path, a watched directory, a descendant of a recursively watched
  /// directory, or an ancestor of an input path (a missing parent being
  /// created or removed).
  fn touches(&self, path: &Path) -> bool {
    if self.roots.iter().any(|root| path == root) {
      return true;
    }
    if self.canonical_roots.iter().any(|root| path == root) {
      return true;
    }
    if self.watched_dirs.iter().any(|(dir, _)| path == dir) {
      return true;
    }
    if self
      .watched_dirs
      .iter()
      .any(|(dir, recursive)| *recursive && path.starts_with(dir))
    {
      return true;
    }
    self
      .roots
      .iter()
      .any(|root| root.starts_with(path) && root != path)
  }
}

impl Drop for FileWatcher {
  fn drop(&mut self) {
    // Unwatch explicitly so the platform watcher stops before the channel and
    // the notification handle are dropped.
    for (dir, _) in &self.watched_dirs {
      let _ = self.watcher.unwatch(dir);
    }
  }
}

/// Add a changed path to a batch, folding the separate rename notifications a
/// platform may emit (source, destination, and the pair) into one rename.
fn push_entry(changed: &mut Vec<ChangedPath>, entry: ChangedPath) {
  match &entry.kind {
    ChangeKind::Renamed { from, to } => {
      changed.retain(|seen| {
        !(seen.kind == ChangeKind::Deleted && &seen.path == from)
          && !(seen.kind == ChangeKind::Created && &seen.path == to)
      });
      if !changed.contains(&entry) {
        changed.push(entry);
      }
    }
    ChangeKind::Created => {
      let is_rename_destination = changed
        .iter()
        .any(|seen| matches!(&seen.kind, ChangeKind::Renamed { to, .. } if to == &entry.path));
      if !is_rename_destination && !changed.contains(&entry) {
        changed.push(entry);
      }
    }
    ChangeKind::Deleted => {
      let is_rename_source = changed
        .iter()
        .any(|seen| matches!(&seen.kind, ChangeKind::Renamed { from, .. } if from == &entry.path));
      if !is_rename_source && !changed.contains(&entry) {
        changed.push(entry);
      }
    }
    ChangeKind::Modified | ChangeKind::Rescan => {
      if !changed.contains(&entry) {
        changed.push(entry);
      }
    }
  }
}

/// Resolve input paths against the current directory so reported events,
/// which the platform watcher reports as absolute paths, match them.
fn absolutize(paths: &[PathBuf]) -> Vec<PathBuf> {
  paths
    .iter()
    .map(|path| {
      if path.is_absolute() {
        path.clone()
      } else {
        std::env::current_dir()
          .map(|current| current.join(path))
          .unwrap_or_else(|_| path.clone())
      }
    })
    .collect()
}

fn recursive_mode(recursive: bool) -> RecursiveMode {
  if recursive {
    RecursiveMode::Recursive
  } else {
    RecursiveMode::NonRecursive
  }
}

fn watch_op(dir: &Path, recursive: bool) -> PathOp {
  if recursive {
    PathOp::watch_recursive(dir.to_path_buf())
  } else {
    PathOp::watch_non_recursive(dir.to_path_buf())
  }
}

fn canonical_roots(paths: &[PathBuf]) -> Vec<PathBuf> {
  paths
    .iter()
    .filter_map(|path| std::fs::canonicalize(path).ok())
    .collect()
}

/// The directory containing `path`; a bare file name is in `.`.
fn parent_dir(path: &Path) -> PathBuf {
  path
    .parent()
    .filter(|parent| !parent.as_os_str().is_empty())
    .map(Path::to_path_buf)
    .unwrap_or_else(|| PathBuf::from("."))
}

/// The directories to watch for a set of input paths, deduplicated.
fn collect_watch_dirs(paths: &[PathBuf]) -> Vec<(PathBuf, bool)> {
  let mut dirs = Vec::new();
  for path in paths {
    dirs.extend(watch_dirs_for(path));
  }
  normalize(dirs)
}

/// The directories to watch for one input path, each with whether the watch
/// is recursive.
///
/// A file is watched through its parent directory tree (recursively) so
/// included files and new wildcard matches are seen without re-arming. The
/// parent's parent is watched non-recursively so removing and recreating the
/// parent produces an event. A missing parent is watched through the nearest
/// existing ancestor. A directory is watched recursively, plus its parent
/// non-recursively. A symlinked input also watches its canonical location.
fn watch_dirs_for(path: &Path) -> Vec<(PathBuf, bool)> {
  let mut dirs: Vec<(PathBuf, bool)> = Vec::new();
  if path.is_dir() {
    dirs.push((path.to_path_buf(), true));
    let parent = parent_dir(path);
    if parent != path && parent.is_dir() {
      dirs.push((parent, false));
    }
  } else {
    let parent = parent_dir(path);
    if parent.is_dir() {
      dirs.push((parent.clone(), true));
      if let Some(grandparent) = parent
        .parent()
        .filter(|grandparent| !grandparent.as_os_str().is_empty())
        && grandparent.is_dir()
      {
        dirs.push((grandparent.to_path_buf(), false));
      }
    } else {
      let mut ancestor = parent.parent().map(Path::to_path_buf);
      while let Some(current) = ancestor.clone() {
        if current.as_os_str().is_empty() || current.is_dir() {
          break;
        }
        ancestor = current.parent().map(Path::to_path_buf);
      }
      if let Some(ancestor) = ancestor.filter(|current| current.is_dir()) {
        dirs.push((ancestor, true));
      }
    }
  }
  if let Ok(canonical) = std::fs::canonicalize(path) {
    let canonical_dir = if canonical.is_dir() {
      Some(canonical)
    } else {
      canonical.parent().map(Path::to_path_buf)
    };
    if let Some(dir) = canonical_dir.filter(|dir| dir.is_dir())
      && !dirs.iter().any(|(seen, _)| *seen == dir)
    {
      dirs.push((dir, true));
    }
  }
  dirs
}

/// Drop directories already covered by a recursive watch and merge duplicate
/// entries, preferring the recursive mode.
fn normalize(dirs: Vec<(PathBuf, bool)>) -> Vec<(PathBuf, bool)> {
  let mut out: Vec<(PathBuf, bool)> = Vec::new();
  for (dir, recursive) in dirs {
    if let Some(index) = out.iter().position(|(seen, _)| *seen == dir) {
      if recursive {
        out[index].1 = true;
      }
      continue;
    }
    if out
      .iter()
      .any(|(seen, seen_recursive)| *seen_recursive && dir.starts_with(seen))
    {
      continue;
    }
    if recursive {
      out.retain(|(seen, _)| !seen.starts_with(&dir));
    }
    out.push((dir, recursive));
  }
  out
}
