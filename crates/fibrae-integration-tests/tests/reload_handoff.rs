//! Provider reload handoff at the highest seam: a KDL configuration change
//! through the manager facade and the real multi-plugin cdylib fixture, with
//! execute returning while the provider-defined reload is still in progress
//! and poll advancing it without a fibrae-imposed timeout.

#![expect(clippy::expect_used, reason = "test assertions use expect")]

mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use fibrae_config::RawEdit;
use fibrae_kdl::KdlConfigurationFormat;
use fibrae_loader::{PluginAction, PluginStatus};
use fibrae_manager::{
  ConfigSetup, Manager, ManagerConfig, OperationOutcome, OperationState, Request,
};
use support::{
  ALPHA, BETA, FIXTURE_ARTIFACT, GAMMA, fixture_manifest, host, key_and_trust, plugin_id, sources,
  write, write_package,
};

fn run(manager: &Manager, request: Request) -> fibrae_manager::OperationResult {
  let handle = manager.execute(request, None).expect("execute");
  let mut result = handle.result();
  while handle.state() == OperationState::InProgress {
    result = handle.poll().expect("poll");
  }
  result
}

fn install_fixture() -> Request {
  Request::Install {
    id: FIXTURE_ARTIFACT.into(),
    version: None,
  }
}

/// A KDL tree over all three fixture plugins, with a reload that needs
/// several observations so execute returns before the handoff finishes.
fn write_tree(root: &Path) -> PathBuf {
  let main = root.join("main.kdl");
  write(
    &main,
    "version 1\nfixture {\n  alpha label=one token=\"alpha-secret\" new_ready_after=3 old_ready_after=3\n  beta \"one\" label=one\n  gamma label=first\n}\n",
  );
  main
}

fn open_manager(
  directory: &Path,
  main: &Path,
  key: &[u8],
  trust: fibrae_distribution::TrustPolicy,
) -> Manager {
  let package_dir = directory.join("available").join("fixture");
  let mut manifest = fixture_manifest("1.0.0", 1);
  write_package(&package_dir, &mut manifest, key);
  Manager::open(ManagerConfig {
    root: directory.join("state"),
    host: host(),
    trust,
    sources: sources(vec![package_dir]),
    config: Some(ConfigSetup {
      format: Arc::new(KdlConfigurationFormat::new()),
      roots: vec![main.to_path_buf()],
    }),
    builtins: Vec::new(),
    kernel: None,
    events: None,
  })
  .expect("manager opens over the KDL tree")
}

fn outcome_for(result: &fibrae_manager::OperationResult, id: &str) -> fibrae_loader::PluginOutcome {
  result
    .plugin_outcomes
    .iter()
    .find(|outcome| outcome.plugin_id == plugin_id(id))
    .cloned()
    .unwrap_or_else(|| panic!("no outcome for {id}: {:?}", result.plugin_outcomes))
}

#[test]
fn a_reload_continues_after_execute_and_completes_on_poll() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key, trust) = key_and_trust();
  let main = write_tree(directory.path());
  let mut manager = open_manager(directory.path(), &main, &key, trust);
  let result = run(&manager, install_fixture());
  assert_eq!(
    result.outcome,
    OperationOutcome::Applied,
    "{:?}",
    result.diagnostics
  );
  for id in [ALPHA, BETA, GAMMA] {
    assert_eq!(
      manager.plugin_view(&plugin_id(id)).expect("view").status,
      PluginStatus::Loaded
    );
  }
  // Changing the configuration starts a provider-defined reload that needs
  // three observations for alpha (the fixture reads new_ready_after and
  // old_ready_after from the effective configuration).
  let mut candidate = manager.compose_configuration().expect("compose");
  candidate
    .apply_raw(RawEdit {
      file: main.clone(),
      text: "version 1\nfixture {\n  alpha label=two token=\"alpha-secret\" new_ready_after=3 old_ready_after=3\n  beta \"one\" label=two\n  gamma label=second\n}\n".into(),
      revealed: false,
    })
    .expect("raw edit");
  let handle = manager.apply_configuration(&candidate).expect("apply");
  // Execute returned while the reload is in progress.
  assert_eq!(handle.state(), OperationState::InProgress);
  let result = handle.result();
  assert_eq!(result.outcome, OperationOutcome::Applied);
  assert_eq!(result.operation, "configure");
  let alpha = outcome_for(&result, ALPHA);
  assert_eq!(alpha.action, PluginAction::Reloaded);
  let reload = alpha.reload.as_ref().expect("alpha reload status");
  assert!(!reload.completed);
  assert!(!reload.new_ready);
  assert!(!reload.old_ready);
  // The plugin stays Loaded while its reload is in progress, and the old
  // configuration keeps serving.
  let view = manager.plugin_view(&plugin_id(ALPHA)).expect("alpha view");
  assert_eq!(view.status, PluginStatus::Loaded);
  assert!(!view.reload.as_ref().expect("view reload").completed);
  // The journal records only the operation and target while the reload runs.
  let journal: serde_json::Value = serde_json::from_slice(
    &std::fs::read(directory.path().join("state/journal.json")).expect("journal"),
  )
  .expect("journal json");
  assert_eq!(
    journal,
    serde_json::json!({"operation": "configure", "target": ""})
  );
  // The first poll advances one step; alpha is not ready yet, so the
  // operation stays in progress and its state is not committed.
  let first = handle.poll().expect("poll");
  assert_eq!(handle.state(), OperationState::InProgress);
  assert_eq!(first.revision, 1, "state is not committed while reloading");
  let alpha = outcome_for(&first, ALPHA);
  let reload = alpha.reload.as_ref().expect("reload");
  assert!(!reload.new_ready);
  assert!(!reload.old_ready);
  // The second poll observes both readiness flags and commits the operation.
  let mut completed = None;
  for _ in 0..10 {
    let polled = handle.poll().expect("poll");
    if handle.state() == OperationState::Completed {
      completed = Some(polled);
      break;
    }
  }
  let completed = completed.expect("the reload completes");
  assert_eq!(completed.outcome, OperationOutcome::Applied);
  assert_eq!(completed.revision, 2);
  assert_eq!(completed.history.len(), 1);
  assert_eq!(completed.history[0].operation, "configure");
  assert!(completed.history[0].succeeded);
  let alpha = outcome_for(&completed, ALPHA);
  assert_eq!(alpha.action, PluginAction::Reloaded);
  let reload = alpha.reload.as_ref().expect("reload");
  assert!(reload.completed);
  assert!(reload.new_ready);
  assert!(reload.old_ready);
  assert_eq!(manager.revision(), 2);
  assert!(!directory.path().join("state/journal.json").exists());
  // Polling again is idempotent.
  let again = handle.poll().expect("poll again");
  assert_eq!(again, completed);
  // The applied configuration is unsaved until save_configuration runs.
  assert!(manager.configuration_status().unsaved);
  manager.save_configuration(&mut candidate).expect("save");
  assert!(!manager.configuration_status().unsaved);
  // The reload was applied: the view now reports the new labels.
  let view = manager.configuration_view();
  let fibrae_config::EffectiveConfiguration::Singleton(alpha_value) = view
    .effective
    .get(&plugin_id(ALPHA))
    .expect("alpha effective")
  else {
    panic!("alpha is a singleton");
  };
  assert_eq!(
    alpha_value.get(&fibrae_config::ConfigPath::key("label")),
    Ok(&fibrae_config::Value::String("two".into()))
  );
}

#[test]
fn a_failed_reload_keeps_the_old_configuration_and_reverts() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key, trust) = key_and_trust();
  let main = write_tree(directory.path());
  let mut manager = open_manager(directory.path(), &main, &key, trust);
  let result = run(&manager, install_fixture());
  assert_eq!(result.outcome, OperationOutcome::Applied);
  let before_status = manager.configuration_status();
  let before_view = manager.configuration_view();
  let before_semantic = before_view.semantic_hash;
  // fail_reload makes the fixture provider report a failed handoff.
  let mut candidate = manager.compose_configuration().expect("compose");
  candidate
    .apply_raw(RawEdit {
      file: main.clone(),
      text: "version 1\nfixture {\n  alpha label=broken token=\"alpha-secret\" fail_reload=#true new_ready_after=3 old_ready_after=3\n  beta \"one\" label=one\n  gamma label=first\n}\n".into(),
      revealed: false,
    })
    .expect("raw edit");
  let handle = manager.apply_configuration(&candidate).expect("apply");
  // A provider that rejects the reload synchronously reports the failure in
  // the execute result without starting a handoff.
  let mut result = handle.result();
  for _ in 0..10 {
    if handle.state() == OperationState::Completed {
      break;
    }
    result = handle.poll().expect("poll");
  }
  assert_eq!(handle.state(), OperationState::Completed);
  assert_eq!(result.outcome, OperationOutcome::Failed, "{result:?}");
  assert_eq!(result.operation, "configure");
  assert!(!result.history.is_empty());
  assert!(!result.history[0].succeeded);
  // The old configuration stays applied and saved; the failed candidate
  // cannot be saved and the file on disk is unchanged.
  let after_status = manager.configuration_status();
  assert_eq!(after_status.applied_hash, before_status.applied_hash);
  assert_eq!(after_status.saved_hash, before_status.saved_hash);
  assert!(!after_status.unsaved);
  let after_view = manager.configuration_view();
  assert_eq!(after_view.semantic_hash, before_semantic);
  assert_eq!(after_view.effective, before_view.effective);
  assert_eq!(
    manager
      .plugin_view(&plugin_id(ALPHA))
      .expect("alpha")
      .status,
    PluginStatus::Loaded
  );
  let error = manager
    .save_configuration(&mut candidate)
    .expect_err("not applied");
  assert_eq!(error.code(), "invalid_request");
  let on_disk = std::fs::read_to_string(&main).expect("main");
  assert!(
    on_disk.contains("label=one"),
    "the file is not rewritten: {on_disk}"
  );
  assert!(!on_disk.contains("label=broken"), "{on_disk}");
  // Restoring the valid configuration applies and saves again.
  let mut candidate = manager.compose_configuration().expect("compose");
  candidate
    .apply_raw(RawEdit {
      file: main.clone(),
      text: "version 1\nfixture {\n  alpha label=restored token=\"alpha-secret\"\n  beta \"one\" label=one\n  gamma label=first\n}\n".into(),
      revealed: false,
    })
    .expect("raw edit");
  let handle = manager.apply_configuration(&candidate).expect("apply");
  let mut result = handle.result();
  while handle.state() == OperationState::InProgress {
    result = handle.poll().expect("poll");
  }
  assert_eq!(result.outcome, OperationOutcome::Applied, "{result:?}");
  manager.save_configuration(&mut candidate).expect("save");
  assert!(!manager.configuration_status().unsaved);
}
