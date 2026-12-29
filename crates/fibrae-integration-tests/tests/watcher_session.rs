//! Configuration session tests over real KDL files, driven by injected
//! file-change notifications: only a semantic change is applied, and a
//! failed recomposition or apply keeps the old configuration.

#![expect(clippy::expect_used, reason = "test assertions use expect")]

mod support;

use std::cell::RefCell;
use std::fs;
use std::path::Path;
use std::rc::Rc;

use fibrae_config::{
  Composition, ConfigPath, EffectiveConfiguration, PluginRegistration, PluginRegistry, Value,
};
use fibrae_kdl::KdlConfigurationFormat;
use fibrae_watcher::{ApplyError, Change, ConfigSession, SessionError, SessionOutcome};
use support::{ALPHA, BETA, fixture_manifest, plugin_id, write};

/// The registry the session composes against: the fixture manifest's plugin
/// descriptors and schemas.
fn registry() -> PluginRegistry {
  let manifest = fixture_manifest("1.0.0", 1);
  let registrations: Vec<PluginRegistration> = manifest
    .plugins
    .into_iter()
    .map(|plugin| PluginRegistration {
      id: plugin.id,
      node_kind: Some(plugin.node_kind),
      schema: Some(plugin.schema),
      dependencies: plugin.dependencies,
      conflicts: plugin.conflicts,
    })
    .collect();
  PluginRegistry::new(registrations).expect("registry")
}

/// Write the configuration tree: a root with a namespace block, a marker,
/// an include of a wildcard directory, and secret fields.
fn write_tree(root: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
  let main = root.join("main.kdl");
  let beta = root.join("parts").join("beta.kdl");
  write(
    &main,
    "version 1\nfixture {\n  alpha label=one token=\"alpha-secret\"\n  include \"parts/*\"\n}\n",
  );
  write(&beta, "beta \"one\" label=one token=\"beta-secret\"\n");
  write(
    &root.join("parts").join("gamma.kdl"),
    "gamma label=first\ngamma label=second\n",
  );
  (main, beta)
}

fn alpha_label(composition: &Composition) -> String {
  let effective = composition
    .effective_configuration(&plugin_id(ALPHA), false)
    .expect("alpha has an effective configuration");
  let EffectiveConfiguration::Singleton(value) = effective else {
    panic!("alpha is a singleton");
  };
  match value
    .get(&ConfigPath::key("label"))
    .expect("alpha has a label")
  {
    Value::String(text) => text.clone(),
    other => panic!("alpha label is a string: {other:?}"),
  }
}

fn beta_instance_label(composition: &Composition, instance: &str) -> String {
  let effective = composition
    .effective_configuration(&plugin_id(BETA), false)
    .expect("beta has an effective configuration");
  let EffectiveConfiguration::Dictionary(instances) = effective else {
    panic!("beta is a dictionary");
  };
  let item = instances
    .iter()
    .find(|item| item.instance == instance)
    .unwrap_or_else(|| panic!("beta instance {instance}"));
  match item
    .value
    .get(&ConfigPath::key("label"))
    .expect("beta label")
  {
    Value::String(text) => text.clone(),
    other => panic!("beta label is a string: {other:?}"),
  }
}

type Log = Rc<RefCell<Vec<String>>>;

fn recorder(log: &Log) -> impl FnMut(&Composition) -> Result<(), ApplyError> + 'static {
  let log = Rc::clone(log);
  move |composition| {
    log.borrow_mut().push(alpha_label(composition));
    Ok(())
  }
}

fn start(main: &Path, log: &Log) -> ConfigSession {
  ConfigSession::new(
    KdlConfigurationFormat::new(),
    vec![main.to_path_buf()],
    registry(),
    recorder(log),
  )
  .expect("session starts")
}

#[test]
fn a_kdl_session_applies_only_on_semantic_change() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (main, beta) = write_tree(directory.path());
  let log: Log = Rc::new(RefCell::new(Vec::new()));
  let mut session = start(&main, &log);

  // The initial composition is recorded without calling the applier.
  assert!(log.borrow().is_empty());
  assert_eq!(alpha_label(session.composition()), "one");
  assert_eq!(beta_instance_label(session.composition(), "one"), "one");
  assert_eq!(
    session.applied_hash(),
    session.composition().semantic_hash()
  );
  // The watched paths cover the root, the root directory, and the include
  // directory discovered through the wildcard.
  let watched = session.watched_paths();
  assert!(watched.contains(&main), "{watched:?}");
  assert!(
    watched.contains(&directory.path().to_path_buf()),
    "{watched:?}"
  );
  assert!(
    watched.contains(&directory.path().join("parts")),
    "{watched:?}"
  );

  // A comment-only edit changes the source-set hash but not the semantic
  // hash, so the applier is not called.
  let before_sources = session.composition().source_set_hash();
  write(
    &main,
    "version 1\n// a comment\nfixture {\n  // namespace: fixture\n  alpha label=one token=\"alpha-secret\"\n  include \"parts/*\"\n}\n",
  );
  let outcome = session
    .handle_change(&Change::modified(main.clone()))
    .expect("a comment is valid");
  assert_eq!(outcome, SessionOutcome::Unchanged);
  assert!(log.borrow().is_empty(), "no apply for a comment edit");
  assert_ne!(session.composition().source_set_hash(), before_sources);
  assert_eq!(alpha_label(session.composition()), "one");

  // A namespace-marker edit is also excluded from the semantic hash.
  write(
    &main,
    "version 1\n// a comment\nfixture {\n  // namespace: something-else\n  alpha label=one token=\"alpha-secret\"\n  include \"parts/*\"\n}\n",
  );
  let outcome = session
    .handle_change(&Change::modified(main.clone()))
    .expect("a marker is valid");
  assert_eq!(outcome, SessionOutcome::Unchanged);
  assert!(log.borrow().is_empty());

  // A semantic edit in an included file applies.
  write(&beta, "beta \"one\" label=two token=\"beta-secret\"\n");
  let outcome = session
    .handle_change(&Change::modified(beta.clone()))
    .expect("the included edit applies");
  assert_eq!(outcome, SessionOutcome::Applied);
  assert_eq!(log.borrow().as_slice(), ["one"]);
  assert_eq!(beta_instance_label(session.composition(), "one"), "two");
  assert_eq!(
    session.applied_hash(),
    session.composition().semantic_hash()
  );
  let applied_hash = session.applied_hash();

  // A new file in the wildcard directory is a semantic change.
  let extra = directory.path().join("parts").join("extra.kdl");
  write(&extra, "beta \"two\" label=two\n");
  let outcome = session
    .handle_change(&Change::created(extra.clone()))
    .expect("the new include applies");
  assert_eq!(outcome, SessionOutcome::Applied);
  assert_eq!(beta_instance_label(session.composition(), "two"), "two");
  assert_ne!(session.applied_hash(), applied_hash);

  // Deleting it removes the instance and applies.
  fs::remove_file(&extra).expect("remove extra");
  let outcome = session
    .handle_change(&Change::deleted(extra))
    .expect("the removed include applies");
  assert_eq!(outcome, SessionOutcome::Applied);
  assert!(
    session
      .composition()
      .declaration_chains()
      .iter()
      .all(
        |chain| !(chain.plugin_id == plugin_id(BETA) && chain.instance.as_deref() == Some("two"))
      ),
    "{:?}",
    session.composition().declaration_chains()
  );
}

#[test]
fn a_kdl_session_keeps_the_old_configuration_on_invalid_or_failed_changes() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (main, beta) = write_tree(directory.path());
  let log: Log = Rc::new(RefCell::new(Vec::new()));
  let failing = Rc::new(RefCell::new(true));
  let fail_flag = Rc::clone(&failing);
  let record = Rc::clone(&log);
  let mut session = ConfigSession::new(
    KdlConfigurationFormat::new(),
    vec![main.clone()],
    registry(),
    move |composition: &Composition| {
      if *fail_flag.borrow() && beta_instance_label(composition, "one") == "broken" {
        return Err(ApplyError::new("the host rejected the configuration"));
      }
      record
        .borrow_mut()
        .push(beta_instance_label(composition, "one"));
      Ok(())
    },
  )
  .expect("session starts");
  let applied_hash = session.applied_hash();
  let sources = session.composition().source_set_hash();

  // A schema error is reported as diagnostics and keeps the old composition.
  write(&beta, "beta \"one\" label=7\n");
  let error = session
    .handle_change(&Change::modified(beta.clone()))
    .expect_err("the wrong type is reported");
  let diagnostics = match &error {
    SessionError::Invalid(diagnostics) => diagnostics,
    other => panic!("expected diagnostics: {other:?}"),
  };
  assert!(
    diagnostics
      .iter()
      .any(|diagnostic| diagnostic.plugin_id == Some(plugin_id(BETA))),
    "{diagnostics:?}"
  );
  assert_eq!(error.code(), "invalid");
  assert_eq!(beta_instance_label(session.composition(), "one"), "one");
  assert_eq!(session.applied_hash(), applied_hash);
  assert_eq!(session.composition().source_set_hash(), sources);
  assert!(log.borrow().is_empty());

  // A syntax error is reported as a parse diagnostic and also keeps the old
  // composition.
  write(&beta, "beta \"one\" label=\n");
  let error = session
    .handle_change(&Change::modified(beta.clone()))
    .expect_err("the parse error is reported");
  let diagnostics = match &error {
    SessionError::Invalid(diagnostics) => diagnostics,
    other => panic!("expected parse diagnostics: {other:?}"),
  };
  assert!(
    diagnostics
      .iter()
      .any(|diagnostic| diagnostic.code == "parse"),
    "{diagnostics:?}"
  );
  assert_eq!(error.code(), "invalid");
  assert_eq!(beta_instance_label(session.composition(), "one"), "one");
  assert_eq!(session.applied_hash(), applied_hash);
  assert!(log.borrow().is_empty());

  // A host-rejected apply keeps the old composition.
  write(&beta, "beta \"one\" label=broken\n");
  let error = session
    .handle_change(&Change::modified(beta.clone()))
    .expect_err("the applier rejects the configuration");
  match &error {
    SessionError::Apply(apply) => {
      assert_eq!(apply.message(), "the host rejected the configuration");
    }
    other => panic!("expected an apply error: {other:?}"),
  }
  assert_eq!(error.code(), "apply");
  assert_eq!(beta_instance_label(session.composition(), "one"), "one");
  assert_eq!(session.applied_hash(), applied_hash);
  assert_eq!(session.composition().source_set_hash(), sources);
  assert!(log.borrow().is_empty());

  // A later valid edit applies, and the host accepts it.
  *failing.borrow_mut() = false;
  write(&beta, "beta \"one\" label=three\n");
  let outcome = session
    .handle_change(&Change::modified(beta.clone()))
    .expect("the valid edit applies");
  assert_eq!(outcome, SessionOutcome::Applied);
  assert_eq!(beta_instance_label(session.composition(), "one"), "three");
  assert_eq!(log.borrow().as_slice(), ["three"]);
  assert_eq!(
    session.applied_hash(),
    session.composition().semantic_hash()
  );
}

#[test]
fn the_initial_configuration_of_a_session_can_be_invalid() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (main, beta) = write_tree(directory.path());
  let log: Log = Rc::new(RefCell::new(Vec::new()));
  write(&beta, "beta \"one\" label=7\n");
  let error = ConfigSession::new(
    KdlConfigurationFormat::new(),
    vec![main.clone()],
    registry(),
    recorder(&log),
  )
  .expect_err("invalid configuration is rejected");
  match error {
    SessionError::Invalid(diagnostics) => {
      assert!(
        diagnostics
          .iter()
          .any(|diagnostic| diagnostic.plugin_id == Some(plugin_id(BETA))),
        "{diagnostics:?}"
      );
    }
    other => panic!("expected diagnostics: {other:?}"),
  }
  assert!(log.borrow().is_empty());
  // A root file that is not valid KDL is reported as a parse diagnostic.
  write(&main, "not kdl {\n");
  let error = ConfigSession::new(
    KdlConfigurationFormat::new(),
    vec![main],
    registry(),
    recorder(&log),
  )
  .expect_err("a parse error is rejected");
  match &error {
    SessionError::Invalid(diagnostics) => {
      assert!(
        diagnostics
          .iter()
          .any(|diagnostic| diagnostic.code == "parse"),
        "{diagnostics:?}"
      );
    }
    other => panic!("expected parse diagnostics: {other:?}"),
  }
  assert_eq!(error.code(), "invalid");
  assert!(log.borrow().is_empty());
}
