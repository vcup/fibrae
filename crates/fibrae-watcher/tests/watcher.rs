//! Real OS watcher tests in temporary directories, plus an end-to-end
//! session test driven by a real watcher.

#![expect(clippy::expect_used, reason = "test assertions use expect")]

mod support;

use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use fibrae_watcher::{Change, ChangeKind, ConfigSession, FileWatcher, SessionOutcome};
use support::{AppliedLog, StubFormat, effective, recorder, registry, write};

const DEBOUNCE: Duration = Duration::from_millis(60);
const WAIT: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(250);

fn watcher(paths: &[PathBuf]) -> FileWatcher {
  FileWatcher::with_debounce(paths, DEBOUNCE).expect("watcher starts")
}

fn mentions(change: &Change, path: &Path) -> bool {
  change.paths.iter().any(|changed| changed.path == path)
}

fn expect_change(watcher: &FileWatcher) -> Change {
  watcher
    .next_change(WAIT)
    .expect("waiting is not an error")
    .expect("a change is reported")
}

fn expect_no_change(watcher: &FileWatcher) {
  let change = watcher.next_change(QUIET).expect("waiting is not an error");
  assert!(change.is_none(), "unexpected change: {change:?}");
}

/// Handle reported changes until none are pending, asserting each is unchanged.
fn drain_unchanged(session: &mut ConfigSession, watcher: &FileWatcher) {
  while let Some(outcome) = session
    .handle_watcher(watcher, QUIET)
    .expect("waiting is not an error")
  {
    assert_eq!(outcome, SessionOutcome::Unchanged);
  }
}

#[test]
fn a_modified_root_is_reported() {
  let dir = tempfile::tempdir().expect("tempdir");
  let root = dir.path().join("config.conf");
  write(&root, "name = alpha\n");
  let watcher = watcher(std::slice::from_ref(&root));
  assert_eq!(watcher.paths(), std::slice::from_ref(&root));
  expect_no_change(&watcher);
  write(&root, "name = beta\n");
  let change = expect_change(&watcher);
  assert!(
    change
      .paths
      .iter()
      .any(|changed| changed.path == root && changed.kind == ChangeKind::Modified),
    "the root is reported as modified: {change:?}"
  );
}

#[test]
fn a_created_root_is_reported() {
  let dir = tempfile::tempdir().expect("tempdir");
  let root = dir.path().join("config.conf");
  let watcher = watcher(std::slice::from_ref(&root));
  write(&root, "name = alpha\n");
  let change = expect_change(&watcher);
  assert!(
    change
      .paths
      .iter()
      .any(|changed| changed.path == root && changed.kind == ChangeKind::Created),
    "the root is reported as created: {change:?}"
  );
}

#[test]
fn a_deleted_root_is_reported() {
  let dir = tempfile::tempdir().expect("tempdir");
  let root = dir.path().join("config.conf");
  write(&root, "name = alpha\n");
  let watcher = watcher(std::slice::from_ref(&root));
  fs::remove_file(&root).expect("remove root");
  let change = expect_change(&watcher);
  assert!(
    change
      .paths
      .iter()
      .any(|changed| changed.path == root && changed.kind == ChangeKind::Deleted),
    "the root is reported as deleted: {change:?}"
  );
}

#[test]
fn a_renamed_root_is_reported_as_a_rename() {
  let dir = tempfile::tempdir().expect("tempdir");
  let root = dir.path().join("config.conf");
  let moved = dir.path().join("moved.conf");
  write(&root, "name = alpha\n");
  let watcher = watcher(std::slice::from_ref(&root));
  fs::rename(&root, &moved).expect("rename root");
  let change = expect_change(&watcher);
  assert!(
    change.paths.iter().any(|changed| changed.kind
      == ChangeKind::Renamed {
        from: root.clone(),
        to: moved.clone(),
      }),
    "the rename is reported: {change:?}"
  );
  // The separate source and destination notifications are folded into the
  // rename rather than reported as a deletion and a creation as well.
  assert!(
    change
      .paths
      .iter()
      .all(|changed| changed.path == root || changed.path == moved),
    "only the renamed paths are named: {change:?}"
  );
}

#[test]
fn a_save_via_rename_reports_the_root() {
  let dir = tempfile::tempdir().expect("tempdir");
  let root = dir.path().join("config.conf");
  write(&root, "name = alpha\n");
  let watcher = watcher(std::slice::from_ref(&root));
  let temp = dir.path().join("config.conf.tmp");
  write(&temp, "name = beta\n");
  fs::rename(&temp, &root).expect("rename over root");
  let change = expect_change(&watcher);
  assert!(
    change.paths.iter().any(|changed| changed.path == root
      && matches!(
        changed.kind,
        ChangeKind::Renamed { .. } | ChangeKind::Created | ChangeKind::Modified
      )),
    "the root is named: {change:?}"
  );
}

#[test]
fn a_new_file_in_a_watched_directory_is_reported() {
  let dir = tempfile::tempdir().expect("tempdir");
  let conf_d = dir.path().join("conf.d");
  fs::create_dir(&conf_d).expect("create include directory");
  let watcher = watcher(std::slice::from_ref(&conf_d));
  let added = conf_d.join("extra.conf");
  write(&added, "port = 2\n");
  let change = expect_change(&watcher);
  assert!(
    change
      .paths
      .iter()
      .any(|changed| changed.path == added && changed.kind == ChangeKind::Created),
    "the new include is reported: {change:?}"
  );
  // A modification of the include is reported too.
  write(&added, "port = 3\n");
  let change = expect_change(&watcher);
  assert!(
    change
      .paths
      .iter()
      .any(|changed| changed.path == added && changed.kind == ChangeKind::Modified),
    "the include edit is reported: {change:?}"
  );
}

#[test]
fn changes_outside_watched_directories_are_ignored() {
  let dir = tempfile::tempdir().expect("tempdir");
  let conf = dir.path().join("conf");
  fs::create_dir(&conf).expect("create conf");
  let root = conf.join("config.conf");
  write(&root, "name = alpha\n");
  let watcher = watcher(std::slice::from_ref(&root));
  // A sibling of the root's directory and a file in another directory are
  // not part of the watched set.
  write(&dir.path().join("unrelated.txt"), "hello");
  let other = tempfile::tempdir().expect("tempdir");
  write(&other.path().join("config.conf"), "name = other\n");
  expect_no_change(&watcher);
}

#[test]
fn plain_reads_do_not_report_changes() {
  let dir = tempfile::tempdir().expect("tempdir");
  let root = dir.path().join("config.conf");
  write(&root, "name = alpha\n");
  let watcher = watcher(std::slice::from_ref(&root));
  for _ in 0..5 {
    let _ = fs::read_to_string(&root).expect("read root");
  }
  expect_no_change(&watcher);
}

#[test]
fn a_burst_of_writes_is_reported_as_one_batch() {
  let dir = tempfile::tempdir().expect("tempdir");
  let root = dir.path().join("config.conf");
  write(&root, "name = alpha\n");
  let watcher = watcher(std::slice::from_ref(&root));
  for index in 0..5 {
    write(&root, &format!("name = alpha\nport = {index}\n"));
  }
  let change = expect_change(&watcher);
  assert_eq!(
    change
      .paths
      .iter()
      .filter(|changed| changed.path == root)
      .count(),
    1,
    "the burst is deduplicated: {change:?}"
  );
  assert!(mentions(&change, &root), "{change:?}");
  expect_no_change(&watcher);
}

#[test]
fn update_paths_rearms_to_new_directories() {
  let dir = tempfile::tempdir().expect("tempdir");
  let conf = dir.path().join("conf");
  let extra = dir.path().join("extra");
  fs::create_dir(&conf).expect("create conf");
  fs::create_dir(&extra).expect("create extra");
  let root = conf.join("config.conf");
  let part = extra.join("part.conf");
  write(&root, "name = alpha\n");
  write(&part, "port = 1\n");
  let mut watcher = watcher(std::slice::from_ref(&root));
  // The include directory is not watched yet.
  write(&part, "port = 2\n");
  expect_no_change(&watcher);
  watcher
    .update_paths(&[root.clone(), extra.clone()])
    .expect("paths update");
  assert_eq!(watcher.paths(), &[root.clone(), extra.clone()]);
  write(&part, "port = 3\n");
  let change = expect_change(&watcher);
  assert!(mentions(&change, &part), "{change:?}");
  // Dropping the include directory stops reporting it.
  watcher
    .update_paths(std::slice::from_ref(&root))
    .expect("paths update");
  write(&part, "port = 4\n");
  expect_no_change(&watcher);
}

#[test]
fn a_root_whose_parent_is_created_later_is_reported() {
  let dir = tempfile::tempdir().expect("tempdir");
  let nested = dir.path().join("nested");
  let root = nested.join("config.conf");
  let watcher = watcher(std::slice::from_ref(&root));
  fs::create_dir(&nested).expect("create parent");
  write(&root, "name = alpha\n");
  let change = expect_change(&watcher);
  assert!(
    mentions(&change, &root) || mentions(&change, &nested),
    "the new root or its directory is reported: {change:?}"
  );
}

#[test]
fn a_removed_parent_directory_is_reported() {
  let dir = tempfile::tempdir().expect("tempdir");
  let conf = dir.path().join("conf");
  fs::create_dir(&conf).expect("create conf");
  let root = conf.join("config.conf");
  write(&root, "name = alpha\n");
  let watcher = watcher(std::slice::from_ref(&root));
  fs::remove_dir_all(&conf).expect("remove conf");
  let change = expect_change(&watcher);
  assert!(
    mentions(&change, &conf) || mentions(&change, &root) || mentions(&change, dir.path()),
    "the removal names the directory or root: {change:?}"
  );
}

#[cfg(unix)]
#[test]
fn a_symlinked_root_reports_edits_to_its_target() {
  let dir = tempfile::tempdir().expect("tempdir");
  let target_dir = tempfile::tempdir().expect("tempdir");
  let target = target_dir.path().join("real.conf");
  write(&target, "name = alpha\n");
  let link = dir.path().join("config.conf");
  std::os::unix::fs::symlink(&target, &link).expect("symlink root");
  let watcher = watcher(std::slice::from_ref(&link));
  write(&target, "name = beta\n");
  let change = expect_change(&watcher);
  assert!(
    mentions(&change, &target) || mentions(&change, &link),
    "the target or link is reported: {change:?}"
  );
}

#[test]
fn a_saved_edit_is_applied_through_the_session() {
  let dir = tempfile::tempdir().expect("tempdir");
  let root = dir.path().join("config.conf");
  write(&root, "name = alpha\nport = 1\n");
  let log: AppliedLog = Rc::new(RefCell::new(Vec::new()));
  let mut session = ConfigSession::new(StubFormat, vec![root.clone()], registry(), recorder(&log))
    .expect("session starts");
  let watcher = session.watcher().expect("watcher starts");
  assert!(
    session
      .handle_watcher(&watcher, Duration::from_millis(150))
      .expect("timeout is not an error")
      .is_none(),
    "nothing changed yet"
  );
  write(&root, "name = beta\nport = 2\n");
  let outcome = session
    .handle_watcher(&watcher, WAIT)
    .expect("waiting is not an error")
    .expect("the edit is reported");
  assert_eq!(outcome, SessionOutcome::Applied);
  assert_eq!(effective(session.composition()), ("beta".to_owned(), 2));
  assert_eq!(log.borrow().len(), 1);
  // An invalid edit is reported and keeps the old configuration.
  write(&root, "not an assignment\n");
  let error = session
    .handle_watcher(&watcher, WAIT)
    .expect_err("the invalid edit is rejected");
  assert_eq!(error.code(), "compose");
  assert_eq!(effective(session.composition()), ("beta".to_owned(), 2));
  assert_eq!(log.borrow().len(), 1);
  // A later valid edit applies from the old configuration.
  write(&root, "name = gamma\nport = 3\n");
  let outcome = session
    .handle_watcher(&watcher, WAIT)
    .expect("waiting is not an error")
    .expect("the edit is reported");
  assert_eq!(outcome, SessionOutcome::Applied);
  assert_eq!(effective(session.composition()), ("gamma".to_owned(), 3));
  assert_eq!(log.borrow().len(), 2);
}

#[test]
fn a_new_wildcard_match_applies_without_rearming() {
  let dir = tempfile::tempdir().expect("tempdir");
  let parts = dir.path().join("conf.d");
  fs::create_dir(&parts).expect("create conf.d");
  let root = dir.path().join("config.conf");
  write(&root, "name = root\nport = 1\ninclude \"conf.d/*\"\n");
  let log: AppliedLog = Rc::new(RefCell::new(Vec::new()));
  let mut session = ConfigSession::new(StubFormat, vec![root.clone()], registry(), recorder(&log))
    .expect("session starts");
  let watcher = session.watcher().expect("watcher starts");
  assert_eq!(effective(session.composition()), ("root".to_owned(), 1));
  // The wildcard directory is empty at start; its first match is reported
  // through the root's directory tree without re-arming.
  let added = parts.join("a.conf");
  write(&added, "name = a\nport = 2\n");
  let outcome = session
    .handle_watcher(&watcher, WAIT)
    .expect("waiting is not an error")
    .expect("the new match is reported");
  assert_eq!(outcome, SessionOutcome::Applied);
  assert_eq!(effective(session.composition()), ("a".to_owned(), 2));
  // A later match applies too.
  let second = parts.join("b.conf");
  write(&second, "name = b\nport = 3\n");
  let outcome = session
    .handle_watcher(&watcher, WAIT)
    .expect("waiting is not an error")
    .expect("the second match is reported");
  assert_eq!(outcome, SessionOutcome::Applied);
  assert_eq!(effective(session.composition()), ("b".to_owned(), 3));
}

#[test]
fn a_new_include_directory_is_rearmed_through_the_session() {
  let dir = tempfile::tempdir().expect("tempdir");
  let conf = dir.path().join("conf");
  fs::create_dir(&conf).expect("create conf");
  let root = conf.join("config.conf");
  write(&root, "name = root\nport = 1\n");
  let log: AppliedLog = Rc::new(RefCell::new(Vec::new()));
  let mut session = ConfigSession::new(StubFormat, vec![root.clone()], registry(), recorder(&log))
    .expect("session starts");
  let mut watcher = session.watcher().expect("watcher starts");
  // A new directory and file under the watched tree do not change the
  // configuration while the root does not include them.
  let extra = conf.join("extra");
  fs::create_dir(&extra).expect("create extra");
  write(&extra.join("part.conf"), "name = part\nport = 2\n");
  // At least one batch reports the new files; none of them changes the
  // configuration while the root does not include them.
  let first = session
    .handle_watcher(&watcher, WAIT)
    .expect("waiting is not an error")
    .expect("the new files are reported");
  assert_eq!(first, SessionOutcome::Unchanged);
  drain_unchanged(&mut session, &watcher);
  assert_eq!(effective(session.composition()), ("root".to_owned(), 1));
  // The root now includes the new directory.
  write(
    &root,
    "name = root\nport = 1\ninclude \"extra/part.conf\"\n",
  );
  let outcome = session
    .handle_watcher(&watcher, WAIT)
    .expect("waiting is not an error")
    .expect("the root edit is reported");
  assert_eq!(outcome, SessionOutcome::Applied);
  assert_eq!(effective(session.composition()), ("part".to_owned(), 2));
  // Re-arm with the new include directory.
  watcher
    .update_paths(&session.watched_paths())
    .expect("paths update");
  write(&extra.join("part.conf"), "name = part\nport = 4\n");
  let outcome = session
    .handle_watcher(&watcher, WAIT)
    .expect("waiting is not an error")
    .expect("the include edit is reported");
  assert_eq!(outcome, SessionOutcome::Applied);
  assert_eq!(effective(session.composition()), ("part".to_owned(), 4));
}
