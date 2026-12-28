//! Configuration session tests: deterministic composition and application
//! driven by injected file-change notifications.

#![expect(clippy::expect_used, reason = "test assertions use expect")]

mod support;

use std::cell::RefCell;
use std::fs;
use std::path::Path;
use std::rc::Rc;

use fibrae_config::{Composition, ConfigError, Severity, codes};
use fibrae_watcher::{ApplyError, Change, ConfigSession, SessionError, SessionOutcome};
use support::{Applied, AppliedLog, StubFormat, effective, recorder, registry, write};

fn start(
  root: &Path,
  applier: impl FnMut(&Composition) -> Result<(), ApplyError> + 'static,
) -> ConfigSession {
  ConfigSession::new(StubFormat, vec![root.to_path_buf()], registry(), applier)
    .expect("session starts")
}

fn applied(log: &AppliedLog) -> Vec<(String, i64)> {
  log
    .borrow()
    .iter()
    .map(|entry| (entry.name.clone(), entry.port))
    .collect()
}

#[test]
fn the_initial_configuration_is_composed_without_applying() {
  let dir = tempfile::tempdir().expect("tempdir");
  let root = dir.path().join("config.conf");
  write(&root, "name = alpha\nport = 9000\n");
  let log: AppliedLog = Rc::new(RefCell::new(Vec::new()));
  let session = start(&root, recorder(&log));
  assert!(
    log.borrow().is_empty(),
    "the host applies the initial configuration itself"
  );
  assert_eq!(effective(session.composition()), ("alpha".to_owned(), 9000));
  assert_eq!(
    session.applied_hash(),
    session.composition().semantic_hash()
  );
  assert_eq!(session.roots().len(), 1);
  assert_eq!(session.roots()[0], root);
  let watched = session.watched_paths();
  assert!(watched.contains(&root), "{watched:?}");
  assert!(watched.contains(&dir.path().to_path_buf()), "{watched:?}");
}

#[test]
fn a_semantic_change_is_applied() {
  let dir = tempfile::tempdir().expect("tempdir");
  let root = dir.path().join("config.conf");
  write(&root, "name = alpha\nport = 9000\n");
  let log: AppliedLog = Rc::new(RefCell::new(Vec::new()));
  let mut session = start(&root, recorder(&log));
  let before = session.applied_hash();
  write(&root, "name = beta\nport = 9100\n");
  let outcome = session
    .handle_change(&Change::modified(root.clone()))
    .expect("the change applies");
  assert_eq!(outcome, SessionOutcome::Applied);
  assert_eq!(effective(session.composition()), ("beta".to_owned(), 9100));
  assert_eq!(applied(&log), vec![("beta".to_owned(), 9100)]);
  let after = session.composition().semantic_hash();
  assert_ne!(before, after);
  assert_eq!(session.applied_hash(), after);
  assert_eq!(log.borrow()[0].hash, after);
}

#[test]
fn a_cosmetic_edit_is_unchanged_and_keeps_the_candidate_current() {
  let dir = tempfile::tempdir().expect("tempdir");
  let root = dir.path().join("config.conf");
  write(&root, "name = alpha\nport = 9000\n");
  let log: AppliedLog = Rc::new(RefCell::new(Vec::new()));
  let mut session = start(&root, recorder(&log));
  let before = session.composition().source_set_hash();
  write(&root, "# a comment\n\nname = alpha\nport = 9000\n");
  let outcome = session
    .handle_change(&Change::modified(root.clone()))
    .expect("a comment is valid");
  assert_eq!(outcome, SessionOutcome::Unchanged);
  assert!(log.borrow().is_empty(), "no apply for a cosmetic edit");
  assert_eq!(effective(session.composition()), ("alpha".to_owned(), 9000));
  assert_ne!(
    session.composition().source_set_hash(),
    before,
    "the candidate reflects the edited file"
  );
  // The candidate is the edited file: the next semantic edit applies from it.
  write(&root, "# a comment\n\nname = beta\nport = 9000\n");
  let outcome = session
    .handle_change(&Change::modified(root.clone()))
    .expect("the edit applies");
  assert_eq!(outcome, SessionOutcome::Applied);
  assert_eq!(effective(session.composition()), ("beta".to_owned(), 9000));
  assert_eq!(applied(&log), vec![("beta".to_owned(), 9000)]);
}

#[test]
fn a_failed_apply_keeps_the_old_configuration_and_retries() {
  let dir = tempfile::tempdir().expect("tempdir");
  let root = dir.path().join("config.conf");
  write(&root, "name = alpha\nport = 9000\n");
  let log: AppliedLog = Rc::new(RefCell::new(Vec::new()));
  let record = Rc::clone(&log);
  let mut session = start(&root, move |composition: &Composition| {
    let (name, port) = effective(composition);
    if name == "broken" {
      return Err(ApplyError::new("the host rejected the configuration"));
    }
    record.borrow_mut().push(Applied {
      hash: composition.semantic_hash(),
      name,
      port,
    });
    Ok(())
  });
  let before = session.applied_hash();
  let sources = session.composition().source_set_hash();
  write(&root, "name = broken\nport = 1\n");
  let error = session
    .handle_change(&Change::modified(root.clone()))
    .expect_err("the apply fails");
  match &error {
    SessionError::Apply(apply) => {
      assert_eq!(apply.message(), "the host rejected the configuration");
    }
    other => panic!("expected an apply error: {other:?}"),
  }
  assert_eq!(error.code(), "apply");
  assert_eq!(
    effective(session.composition()),
    ("alpha".to_owned(), 9000),
    "the old configuration is kept"
  );
  assert_eq!(session.applied_hash(), before);
  assert_eq!(session.composition().source_set_hash(), sources);
  assert!(log.borrow().is_empty());
  // The same failing file still fails; the old configuration is still kept.
  let error = session
    .handle_change(&Change::modified(root.clone()))
    .expect_err("the apply still fails");
  assert!(matches!(error, SessionError::Apply(_)));
  assert_eq!(effective(session.composition()), ("alpha".to_owned(), 9000));
  // A later valid edit applies.
  write(&root, "name = gamma\nport = 2\n");
  let outcome = session
    .handle_change(&Change::modified(root.clone()))
    .expect("the edit applies");
  assert_eq!(outcome, SessionOutcome::Applied);
  assert_eq!(effective(session.composition()), ("gamma".to_owned(), 2));
  assert_eq!(applied(&log), vec![("gamma".to_owned(), 2)]);
}

#[test]
fn a_failed_recomposition_keeps_the_old_configuration() {
  let dir = tempfile::tempdir().expect("tempdir");
  let root = dir.path().join("config.conf");
  write(&root, "name = alpha\nport = 9000\n");
  let log: AppliedLog = Rc::new(RefCell::new(Vec::new()));
  let mut session = start(&root, recorder(&log));
  let sources = session.composition().source_set_hash();
  write(&root, "not an assignment\n");
  let error = session
    .handle_change(&Change::modified(root.clone()))
    .expect_err("the parse error is reported");
  match &error {
    SessionError::Compose(ConfigError::Parse(message)) => {
      assert!(message.contains("invalid line"), "{message}");
    }
    other => panic!("expected a parse error: {other:?}"),
  }
  assert_eq!(error.code(), "compose");
  assert_eq!(effective(session.composition()), ("alpha".to_owned(), 9000));
  assert_eq!(session.composition().source_set_hash(), sources);
  assert!(log.borrow().is_empty());
  // A schema error is reported as diagnostics and also keeps the old configuration.
  write(&root, "name = alpha\nport = 9000\nbogus = 1\n");
  let error = session
    .handle_change(&Change::modified(root.clone()))
    .expect_err("the unknown field is reported");
  let diagnostics = match &error {
    SessionError::Invalid(diagnostics) => diagnostics,
    other => panic!("expected diagnostics: {other:?}"),
  };
  assert!(
    diagnostics
      .iter()
      .any(|diagnostic| diagnostic.code == codes::UNKNOWN_FIELD),
    "{diagnostics:?}"
  );
  assert!(
    diagnostics
      .iter()
      .all(|diagnostic| diagnostic.severity == Severity::Error),
    "{diagnostics:?}"
  );
  assert_eq!(error.code(), "invalid");
  assert_eq!(effective(session.composition()), ("alpha".to_owned(), 9000));
  assert!(log.borrow().is_empty());
  // A valid edit afterwards applies.
  write(&root, "name = delta\nport = 3\n");
  let outcome = session
    .handle_change(&Change::modified(root.clone()))
    .expect("the edit applies");
  assert_eq!(outcome, SessionOutcome::Applied);
  assert_eq!(effective(session.composition()), ("delta".to_owned(), 3));
}

#[test]
fn an_empty_change_does_not_recompose() {
  let dir = tempfile::tempdir().expect("tempdir");
  let root = dir.path().join("config.conf");
  write(&root, "name = alpha\nport = 9000\n");
  let log: AppliedLog = Rc::new(RefCell::new(Vec::new()));
  let mut session = start(&root, recorder(&log));
  write(&root, "name = beta\nport = 9000\n");
  let outcome = session
    .handle_change(&Change::default())
    .expect("an empty change is not an error");
  assert_eq!(outcome, SessionOutcome::Unchanged);
  let outcome = session
    .handle_change(&Change::new(Vec::new()))
    .expect("an empty change is not an error");
  assert_eq!(outcome, SessionOutcome::Unchanged);
  assert!(
    log.borrow().is_empty(),
    "an empty change does not apply the pending edit"
  );
  assert_eq!(effective(session.composition()), ("alpha".to_owned(), 9000));
  // The next real notification observes the pending edit.
  let outcome = session
    .handle_change(&Change::modified(root.clone()))
    .expect("the edit applies");
  assert_eq!(outcome, SessionOutcome::Applied);
  assert_eq!(effective(session.composition()), ("beta".to_owned(), 9000));
}

#[test]
fn watched_paths_cover_roots_and_include_directories() {
  let dir = tempfile::tempdir().expect("tempdir");
  let conf = dir.path().join("conf");
  let extra = conf.join("extra");
  let parts = conf.join("conf.d");
  fs::create_dir_all(&extra).expect("create extra directory");
  fs::create_dir_all(&parts).expect("create conf.d directory");
  let root = conf.join("config.conf");
  write(
    &root,
    "name = root\nport = 1\ninclude \"extra/more.conf\"\ninclude \"conf.d/*\"\n",
  );
  write(&extra.join("more.conf"), "name = more\nport = 2\n");
  write(&parts.join("a.conf"), "name = a\nport = 3\n");
  let log: AppliedLog = Rc::new(RefCell::new(Vec::new()));
  let mut session = start(&root, recorder(&log));
  assert_eq!(effective(session.composition()), ("a".to_owned(), 3));
  let watched = session.watched_paths();
  for expected in [&root, &conf, &extra, &parts] {
    assert!(watched.contains(expected), "{expected:?} in {watched:?}");
  }
  let mut unique = watched.clone();
  unique.sort();
  unique.dedup();
  assert_eq!(unique.len(), watched.len(), "watched paths are unique");
  // A new file in the wildcard directory is a semantic change.
  let added = parts.join("b.conf");
  write(&added, "name = b\nport = 5\n");
  let outcome = session
    .handle_change(&Change::created(added))
    .expect("the new include applies");
  assert_eq!(outcome, SessionOutcome::Applied);
  assert_eq!(effective(session.composition()), ("b".to_owned(), 5));
  // A new include directory joins the watched set.
  let other = conf.join("other");
  fs::create_dir_all(&other).expect("create other directory");
  write(&other.join("third.conf"), "name = third\nport = 7\n");
  write(
    &root,
    "name = root\nport = 1\ninclude \"extra/more.conf\"\ninclude \"conf.d/*\"\ninclude \"other/third.conf\"\n",
  );
  let outcome = session
    .handle_change(&Change::modified(root.clone()))
    .expect("the new include applies");
  assert_eq!(outcome, SessionOutcome::Applied);
  assert_eq!(effective(session.composition()), ("third".to_owned(), 7));
  assert!(
    session.watched_paths().contains(&other),
    "{:?}",
    session.watched_paths()
  );
}

#[test]
fn injected_change_kinds_are_all_recomposed() {
  let dir = tempfile::tempdir().expect("tempdir");
  let root = dir.path().join("config.conf");
  write(&root, "name = alpha\nport = 1\n");
  let log: AppliedLog = Rc::new(RefCell::new(Vec::new()));
  let mut session = start(&root, recorder(&log));
  let changes = [
    Change::created(root.clone()),
    Change::modified(root.clone()),
    Change::deleted(root.clone()),
    Change::renamed(root.clone(), dir.path().join("moved.conf")),
    Change::rescan([root.clone()]),
  ];
  for (index, change) in changes.iter().enumerate() {
    let port = index as i64 + 2;
    write(&root, &format!("name = alpha\nport = {port}\n"));
    let outcome = session
      .handle_change(change)
      .expect("every injected change is recomposed");
    assert_eq!(outcome, SessionOutcome::Applied, "{change:?}");
    assert_eq!(effective(session.composition()), ("alpha".to_owned(), port));
  }
  assert_eq!(log.borrow().len(), changes.len());
}

#[test]
fn an_invalid_initial_configuration_is_rejected() {
  let dir = tempfile::tempdir().expect("tempdir");
  let root = dir.path().join("config.conf");
  write(&root, "name = alpha\nbogus = 1\n");
  let log: AppliedLog = Rc::new(RefCell::new(Vec::new()));
  let error = ConfigSession::new(StubFormat, vec![root.clone()], registry(), recorder(&log))
    .expect_err("invalid configuration is rejected");
  match error {
    SessionError::Invalid(diagnostics) => {
      assert!(
        diagnostics
          .iter()
          .any(|diagnostic| diagnostic.code == codes::UNKNOWN_FIELD),
        "{diagnostics:?}"
      );
    }
    other => panic!("expected diagnostics: {other:?}"),
  }
  assert!(log.borrow().is_empty());
  write(&root, "not an assignment\n");
  let error = ConfigSession::new(StubFormat, vec![root], registry(), recorder(&log))
    .expect_err("a parse error is rejected");
  assert!(matches!(
    error,
    SessionError::Compose(ConfigError::Parse(_))
  ));
  assert!(log.borrow().is_empty());
}
