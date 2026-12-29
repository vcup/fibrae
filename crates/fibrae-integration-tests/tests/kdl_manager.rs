//! Highest-seam tests: a temporary KDL configuration tree composed through
//! the real KDL adapter and the manager configuration facade, with a built-in
//! provider, real signed fixture packages, and the real multi-plugin cdylib.

#![expect(clippy::expect_used, reason = "test assertions use expect")]

mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use fibrae_config::{
  ChangeKind, ConfigPath, EditChange, EditTarget, EffectiveConfiguration, PluginId, RawEdit,
  SecretEdit, StructuredEdit, Value,
};
use fibrae_kdl::{KdlConfigurationFormat, SECRET_PLACEHOLDER};
use fibrae_manager::{
  ConfigSetup, Manager, ManagerConfig, OperationOutcome, OperationState, PluginStatus, Request,
};
use support::{
  ALPHA, BETA, BUILTIN_ARTIFACT, FIXTURE_ARTIFACT, GAMMA, builtin_artifact, fixture_manifest, host,
  key_and_trust, plugin_id, sources, write, write_package,
};

/// Write the configuration tree:
///
/// ```kdl
/// version 1
/// fixture {
///   // namespace: wrong
///   alpha label=first token="hunter2-secret"
///   include "parts/more.kdl"
/// }
/// ```
///
/// and `parts/more.kdl`:
///
/// ```kdl
/// alpha label=second token="hunter2-secret"
/// beta "one" label=one token="beta-secret"
/// beta "two" label=two
/// gamma label=first
/// gamma label=second
/// ```
///
/// The root declares alpha once and the include declares it again, so the
/// chain reports the root declaration as overridden. The root marker is
/// deliberately wrong so a structured save corrects it.
fn write_tree(root: &Path) -> (PathBuf, PathBuf) {
  let main = root.join("main.kdl");
  let parts = root.join("parts").join("more.kdl");
  write(
    &main,
    "version 1\nfixture {\n  // namespace: wrong\n  alpha label=first token=\"hunter2-secret\"\n  include \"parts/more.kdl\"\n}\n",
  );
  write(
    &parts,
    "alpha label=second token=\"hunter2-secret\"\nbeta \"one\" label=one token=\"beta-secret\"\nbeta \"two\" label=two\ngamma label=first\ngamma label=second\n",
  );
  (main, parts)
}

/// A manager over the configuration tree with the built-in alpha provider and
/// the real fixture package available as a local source.
fn open_manager(
  directory: &Path,
  main: &Path,
  key: &[u8],
  trust: fibrae_distribution::TrustPolicy,
) -> (Manager, Arc<Mutex<Vec<String>>>) {
  let package_dir = directory.join("available").join("fixture");
  let mut manifest = fixture_manifest("1.0.0", 1);
  write_package(&package_dir, &mut manifest, key);
  let events = Arc::new(Mutex::new(Vec::new()));
  let manager = Manager::open(ManagerConfig {
    root: directory.join("state"),
    host: host(),
    trust,
    sources: sources(vec![package_dir]),
    config: Some(ConfigSetup {
      format: Arc::new(KdlConfigurationFormat::new()),
      roots: vec![main.to_path_buf()],
    }),
    builtins: vec![builtin_artifact(ALPHA, Arc::clone(&events))],
    kernel: None,
    events: None,
  })
  .expect("manager opens over the KDL tree");
  (manager, events)
}

fn singleton_label(value: &Value) -> String {
  match value
    .get(&ConfigPath::key("label"))
    .expect("effective value has a label")
  {
    Value::String(text) => text.clone(),
    other => panic!("label is a string: {other:?}"),
  }
}

fn singleton_token(value: &Value) -> String {
  match value
    .get(&ConfigPath::key("token"))
    .expect("effective value has a token")
  {
    Value::String(text) => text.clone(),
    other => panic!("token is a string: {other:?}"),
  }
}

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

fn effective_singleton(
  configuration: &fibrae_manager::Configuration,
  id: &str,
  reveal: bool,
) -> Value {
  match configuration
    .effective_configuration(&plugin_id(id), reveal)
    .expect("effective configuration")
  {
    EffectiveConfiguration::Singleton(value) => value,
    other => panic!("{id} is a singleton: {other:?}"),
  }
}

#[test]
fn a_kdl_tree_composes_through_the_manager_with_a_builtin_provider() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key, trust) = key_and_trust();
  let (main, parts) = write_tree(directory.path());
  let (manager, events) = open_manager(directory.path(), &main, &key, trust);

  // Before the dynamic artifact is installed only the built-in provider
  // exists, so the fixture namespace resolves alpha and reports beta and
  // gamma as missing plugins without any validation warning.
  let view = manager.configuration_view();
  assert_eq!(view.roots, vec![main.clone()]);
  assert_eq!(
    view.files,
    vec![main.clone(), parts.clone()],
    "the include expands into the source set"
  );
  assert!(view.diagnostics.is_empty(), "{:?}", view.diagnostics);
  assert_eq!(
    view
      .missing_plugins
      .iter()
      .map(PluginId::as_str)
      .collect::<Vec<_>>(),
    vec![BETA, GAMMA]
  );
  let alpha = plugin_id(ALPHA);
  assert_eq!(
    view.declaration_chains.len(),
    1,
    "only alpha resolves before install: {:?}",
    view.declaration_chains
  );
  let chain = &view.declaration_chains[0];
  assert_eq!(chain.plugin_id, alpha);
  assert_eq!(chain.declarations.len(), 2, "alpha is declared twice");
  assert_eq!(chain.declarations[0].file, main);
  assert!(!chain.declarations[0].effective);
  assert_eq!(chain.declarations[1].file, parts);
  assert!(chain.declarations[1].effective);
  // The built-in provider loaded the effective configuration.
  assert_eq!(
    manager.plugin_view(&alpha).expect("alpha view").status,
    PluginStatus::Loaded
  );
  assert_eq!(
    events.lock().expect("events").as_slice(),
    ["load:fixture.alpha"]
  );
  let effective = view.effective.get(&alpha).expect("alpha effective");
  let EffectiveConfiguration::Singleton(value) = effective else {
    panic!("alpha is a singleton");
  };
  assert_eq!(
    singleton_label(value),
    "second",
    "the later declaration wins"
  );
  // Effective reads are masked and the raw value is not in the view.
  let masked = singleton_token(value);
  assert_ne!(masked, "hunter2-secret");
  assert!(masked.contains('*'), "{masked}");
  let view_json = serde_json::to_string(&view).expect("view json");
  assert!(!view_json.contains("hunter2"), "{view_json}");
  assert!(!view_json.contains("beta-secret"), "{view_json}");
  // The candidate reveals only on request and matches the view's hashes.
  let candidate = manager.compose_configuration().expect("compose");
  assert_eq!(candidate.semantic_hash(), view.semantic_hash);
  assert_eq!(candidate.source_set_hash(), view.source_set_hash);
  let revealed = effective_singleton(&candidate, ALPHA, true);
  assert_eq!(singleton_token(&revealed), "hunter2-secret");
  assert!(manager.validate_configuration(&candidate).is_empty());
}

#[test]
fn installing_the_fixture_resolves_every_plugin_and_declaration_chain() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key, trust) = key_and_trust();
  let (main, parts) = write_tree(directory.path());
  let (manager, _events) = open_manager(directory.path(), &main, &key, trust);
  let result = run(&manager, install_fixture());
  assert_eq!(
    result.outcome,
    OperationOutcome::Applied,
    "{:?}",
    result.diagnostics
  );
  assert_eq!(result.revision, 1);

  let view = manager.configuration_view();
  assert!(view.diagnostics.is_empty(), "{:?}", view.diagnostics);
  assert!(
    view.missing_plugins.is_empty(),
    "{:?}",
    view.missing_plugins
  );
  assert_eq!(view.files, vec![main.clone(), parts.clone()]);
  let alpha = plugin_id(ALPHA);
  let beta = plugin_id(BETA);
  let gamma = plugin_id(GAMMA);

  // Declaration chains: alpha is overridden, beta has two dictionary
  // instances, gamma is an ordered array.
  let chain = |id: &PluginId, instance: Option<&str>| {
    view
      .declaration_chains
      .iter()
      .find(|chain| &chain.plugin_id == id && chain.instance.as_deref() == instance)
      .unwrap_or_else(|| {
        panic!(
          "no chain for {id} {instance:?}: {:?}",
          view.declaration_chains
        )
      })
  };
  let alpha_chain = chain(&alpha, None);
  assert_eq!(alpha_chain.declarations.len(), 2);
  assert!(!alpha_chain.declarations[0].effective);
  assert!(alpha_chain.declarations[1].effective);
  assert_eq!(alpha_chain.declarations[0].file, main);
  assert_eq!(alpha_chain.declarations[1].file, parts);
  let beta_one = chain(&beta, Some("one"));
  assert_eq!(beta_one.declarations.len(), 1);
  assert!(beta_one.declarations[0].effective);
  let beta_two = chain(&beta, Some("two"));
  assert_eq!(beta_two.declarations.len(), 1);
  let gamma_chain = chain(&gamma, None);
  assert_eq!(gamma_chain.declarations.len(), 2);
  assert!(gamma_chain.declarations.iter().all(|item| item.effective));
  assert_eq!(
    gamma_chain
      .declarations
      .iter()
      .map(|item| item.array_index.expect("array index"))
      .collect::<Vec<_>>(),
    vec![0, 1]
  );

  // Effective configuration: alpha is masked, beta is a dictionary keyed by
  // instance ID, gamma is an ordered array.
  let effective = view.effective.get(&alpha).expect("alpha effective");
  let EffectiveConfiguration::Singleton(alpha_value) = effective else {
    panic!("alpha is a singleton");
  };
  assert_eq!(singleton_label(alpha_value), "second");
  let masked = singleton_token(alpha_value);
  assert!(
    masked.contains('*') && masked != "hunter2-secret",
    "{masked}"
  );
  let EffectiveConfiguration::Dictionary(instances) = view.effective.get(&beta).expect("beta")
  else {
    panic!("beta is a dictionary");
  };
  assert_eq!(
    instances
      .iter()
      .map(|instance| instance.instance.as_str())
      .collect::<Vec<_>>(),
    vec!["one", "two"]
  );
  let one = instances
    .iter()
    .find(|instance| instance.instance == "one")
    .expect("beta one");
  assert_eq!(singleton_label(&one.value), "one");
  let beta_token = singleton_token(&one.value);
  assert!(
    beta_token.contains('*') && beta_token != "beta-secret",
    "{beta_token}"
  );
  let two = instances
    .iter()
    .find(|instance| instance.instance == "two")
    .expect("beta two");
  assert_eq!(singleton_label(&two.value), "two");
  let EffectiveConfiguration::Array(items) = view.effective.get(&gamma).expect("gamma") else {
    panic!("gamma is an array");
  };
  assert_eq!(items.len(), 2);
  assert_eq!(singleton_label(&items[0]), "first");
  assert_eq!(singleton_label(&items[1]), "second");

  // The candidate's semantic hash covers the effective configuration; the
  // manager's view reports the same hash.
  let candidate = manager.compose_configuration().expect("compose");
  assert_eq!(candidate.semantic_hash(), view.semantic_hash);
  assert_eq!(candidate.source_set_hash(), view.source_set_hash);
  assert!(manager.validate_configuration(&candidate).is_empty());
  // Secrets are absent from every serialized manager view and the state.
  let view_json = serde_json::to_string(&view).expect("view json");
  for secret in ["hunter2", "beta-secret", "default-token"] {
    assert!(!view_json.contains(secret), "{secret} leaked: {view_json}");
  }
  let state = fs::read_to_string(directory.path().join("state/state.json")).expect("state");
  assert!(!state.contains("hunter2"), "{state}");
  assert!(!state.contains("beta-secret"), "{state}");
  // The built-in provider remains effective for alpha after the dynamic
  // candidate appears; a new candidate never displaces it.
  let alpha_view = manager.plugin_view(&alpha).expect("alpha view");
  assert_eq!(alpha_view.candidates.len(), 2);
  assert_eq!(
    alpha_view
      .effective_provider
      .as_ref()
      .map(|provider| provider.source),
    Some(fibrae_manager::ProviderSource::Builtin)
  );
  assert_eq!(
    alpha_view
      .effective_provider
      .as_ref()
      .map(|provider| provider.artifact.as_str()),
    Some(BUILTIN_ARTIFACT)
  );
  // The dynamic providers of the multi-plugin fixture loaded and share one
  // code handle for the artifact.
  for id in [&beta, &gamma] {
    let plugin_view = manager.plugin_view(id).expect("plugin view");
    assert_eq!(plugin_view.status, PluginStatus::Loaded);
    assert_eq!(
      plugin_view
        .effective_provider
        .as_ref()
        .map(|provider| provider.source),
      Some(fibrae_manager::ProviderSource::Dynamic)
    );
  }
  assert_eq!(
    manager
      .host()
      .handles(&fibrae_abi::ArtifactId::new(FIXTURE_ARTIFACT).expect("artifact id")),
    1
  );
}

#[test]
fn a_structured_edit_of_the_effective_declaration_changes_and_saves_the_included_file() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key, trust) = key_and_trust();
  let (main, parts) = write_tree(directory.path());
  let (mut manager, _events) = open_manager(directory.path(), &main, &key, trust);
  run(&manager, install_fixture());
  let before = manager.configuration_status();
  let view_before = manager.configuration_view();
  let before_main = fs::read_to_string(&main).expect("main before");
  let before_parts = fs::read_to_string(&parts).expect("parts before");

  // Target the effective alpha declaration in the included file and change
  // its label. The root file is not touched.
  let mut candidate = manager.compose_configuration().expect("compose");
  let edit = StructuredEdit {
    file: parts.clone(),
    target: EditTarget::Existing {
      plugin_id: plugin_id(ALPHA),
      instance: None,
      array_index: None,
      declaration_order: None,
    },
    change: EditChange::SetField {
      field: "label".into(),
      value: Value::String("edited".into()),
      placement: None,
    },
  };
  let diff = candidate.apply_structured(edit).expect("structured edit");
  assert!(diff.changed, "{diff:?}");
  assert!(
    diff
      .changes
      .iter()
      .any(|change| matches!(change.kind, ChangeKind::Changed)
        && change.plugin_id == Some(plugin_id(ALPHA))),
    "{diff:?}"
  );
  // The candidate now differs from the applied and saved configuration.
  assert_ne!(candidate.semantic_hash(), view_before.semantic_hash);
  let raw = candidate.read_raw(&parts, false).expect("raw masked");
  assert!(raw.contains("label=edited"), "{raw}");
  assert!(raw.contains(SECRET_PLACEHOLDER), "{raw}");
  assert!(!raw.contains("hunter2-secret"), "{raw}");
  let revealed = candidate.read_raw(&parts, true).expect("raw revealed");
  assert!(revealed.contains("hunter2-secret"), "{revealed}");
  // Apply: runtime changes, disk is untouched, and the status reports unsaved.
  let handle = manager.apply_configuration(&candidate).expect("apply");
  assert_eq!(handle.state(), OperationState::Completed);
  let result = handle.result();
  assert_eq!(
    result.outcome,
    OperationOutcome::Applied,
    "{:?}",
    result.diagnostics
  );
  assert_eq!(result.operation, "configure");
  let status = manager.configuration_status();
  assert!(status.unsaved);
  assert_ne!(status.applied_hash, status.saved_hash);
  assert_eq!(
    fs::read_to_string(&main).expect("main on disk"),
    before_main
  );
  assert_eq!(
    fs::read_to_string(&parts).expect("parts on disk"),
    before_parts
  );
  // Saving writes the included file and leaves the root file alone.
  manager.save_configuration(&mut candidate).expect("save");
  let after = manager.configuration_status();
  assert!(!after.unsaved);
  assert_eq!(after.applied_hash, after.saved_hash);
  let saved = fs::read_to_string(&parts).expect("parts saved");
  assert!(saved.contains("label=edited"), "{saved}");
  assert!(saved.contains("token=\"hunter2-secret\""), "{saved}");
  assert_eq!(
    fs::read_to_string(&main).expect("main after save"),
    before_main
  );
  assert_eq!(before.applied_hash, Some(view_before.semantic_hash));
  assert_ne!(after.applied_hash, before.applied_hash);
  // The view reflects the applied configuration.
  let view = manager.configuration_view();
  let alpha_chain = view
    .declaration_chains
    .iter()
    .find(|chain| chain.plugin_id == plugin_id(ALPHA))
    .expect("alpha chain");
  assert_eq!(alpha_chain.declarations.len(), 2);
  assert!(alpha_chain.declarations[1].effective);
  let EffectiveConfiguration::Singleton(alpha_value) =
    view.effective.get(&plugin_id(ALPHA)).expect("alpha")
  else {
    panic!("alpha is a singleton");
  };
  assert_eq!(singleton_label(alpha_value), "edited");
}

#[test]
fn a_structured_edit_of_an_overridden_declaration_saves_and_corrects_the_root_marker() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key, trust) = key_and_trust();
  let (main, parts) = write_tree(directory.path());
  let (mut manager, _events) = open_manager(directory.path(), &main, &key, trust);
  run(&manager, install_fixture());
  let view_before = manager.configuration_view();
  let before_source = fs::read_to_string(&main).expect("main before");
  let before_parts = fs::read_to_string(&parts).expect("parts before");
  // The root marker is wrong on disk and on an unedited read.
  let untouched = manager.compose_configuration().expect("compose");
  let untouched_raw = untouched.read_raw(&main, false).expect("raw before");
  assert!(
    untouched_raw.contains("// namespace: wrong"),
    "{untouched_raw}"
  );
  assert!(
    before_source.contains("// namespace: wrong"),
    "{before_source}"
  );

  // Target the overridden alpha declaration explicitly in the root file and
  // change its label. The root marker is wrong and is corrected on save.
  let mut candidate = manager.compose_configuration().expect("compose");
  let edit = StructuredEdit {
    file: main.clone(),
    target: EditTarget::Existing {
      plugin_id: plugin_id(ALPHA),
      instance: None,
      array_index: None,
      declaration_order: Some(view_before.declaration_chains[0].declarations[0].order),
    },
    change: EditChange::SetField {
      field: "label".into(),
      value: Value::String("edited".into()),
      placement: None,
    },
  };
  let diff = candidate.apply_structured(edit).expect("structured edit");
  // The edited declaration is overridden, so the effective configuration and
  // the semantic hash do not change.
  assert!(!diff.changed, "{diff:?}");
  assert_eq!(candidate.semantic_hash(), view_before.semantic_hash);
  let raw = candidate.read_raw(&main, false).expect("raw masked");
  assert!(raw.contains("label=edited"), "{raw}");
  assert!(raw.contains(SECRET_PLACEHOLDER), "{raw}");
  assert!(!raw.contains("hunter2-secret"), "{raw}");
  // The structured edit corrects the marker in the candidate; disk still has
  // the old text until save.
  assert!(raw.contains("// namespace: fixture"), "{raw}");
  assert!(!raw.contains("// namespace: wrong"), "{raw}");
  let revealed = candidate.read_raw(&main, true).expect("raw revealed");
  assert!(revealed.contains("hunter2-secret"), "{revealed}");
  // Apply succeeds without changing the effective configuration; the disk is
  // untouched.
  let handle = manager.apply_configuration(&candidate).expect("apply");
  assert_eq!(handle.state(), OperationState::Completed);
  let result = handle.result();
  assert_eq!(
    result.outcome,
    OperationOutcome::Applied,
    "{:?}",
    result.diagnostics
  );
  assert_eq!(result.operation, "configure");
  assert_eq!(
    fs::read_to_string(&main).expect("main on disk"),
    before_source
  );
  // Saving writes the edited root file, corrects the marker, and preserves
  // the untouched bytes and the secret. The included file is not rewritten.
  manager.save_configuration(&mut candidate).expect("save");
  let saved = fs::read_to_string(&main).expect("main saved");
  assert!(saved.contains("// namespace: fixture"), "{saved}");
  assert!(!saved.contains("// namespace: wrong"), "{saved}");
  assert!(saved.contains("label=edited"), "{saved}");
  assert!(saved.contains("token=\"hunter2-secret\""), "{saved}");
  assert!(saved.contains("include \"parts/more.kdl\""), "{saved}");
  assert_eq!(
    fs::read_to_string(&parts).expect("parts after save"),
    before_parts,
    "the included file is not rewritten"
  );
  // The effective declaration still wins, so alpha resolves to the include's
  // label.
  let view = manager.configuration_view();
  let alpha_chain = view
    .declaration_chains
    .iter()
    .find(|chain| chain.plugin_id == plugin_id(ALPHA))
    .expect("alpha chain");
  assert_eq!(alpha_chain.declarations.len(), 2);
  assert!(!alpha_chain.declarations[0].effective);
  assert!(alpha_chain.declarations[1].effective);
  let EffectiveConfiguration::Singleton(alpha_value) =
    view.effective.get(&plugin_id(ALPHA)).expect("alpha")
  else {
    panic!("alpha is a singleton");
  };
  assert_eq!(
    singleton_label(alpha_value),
    "second",
    "the effective declaration still wins"
  );
}

#[test]
fn a_secret_edit_applies_and_saves_without_reading_the_secret() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key, trust) = key_and_trust();
  let (main, parts) = write_tree(directory.path());
  let (mut manager, _events) = open_manager(directory.path(), &main, &key, trust);
  run(&manager, install_fixture());
  let mut candidate = manager.compose_configuration().expect("compose");
  let before = effective_singleton(&candidate, ALPHA, true);
  assert_eq!(singleton_token(&before), "hunter2-secret");
  // Set the secret on the effective declaration in the included file. The
  // structured edit never needs the current secret value.
  let edit = StructuredEdit {
    file: parts.clone(),
    target: EditTarget::Existing {
      plugin_id: plugin_id(ALPHA),
      instance: None,
      array_index: None,
      declaration_order: None,
    },
    change: EditChange::SetSecret {
      field: "token".into(),
      edit: SecretEdit::Set("rotated-secret".into()),
    },
  };
  candidate.apply_structured(edit).expect("set secret");
  // The raw read masks the new secret; the revealed read shows it.
  let masked = candidate.read_raw(&parts, false).expect("masked");
  assert!(masked.contains(SECRET_PLACEHOLDER), "{masked}");
  assert!(!masked.contains("rotated-secret"), "{masked}");
  let revealed = candidate.read_raw(&parts, true).expect("revealed");
  assert!(revealed.contains("rotated-secret"), "{revealed}");
  let handle = manager.apply_configuration(&candidate).expect("apply");
  assert_eq!(handle.state(), OperationState::Completed);
  assert_eq!(handle.result().outcome, OperationOutcome::Applied);
  manager.save_configuration(&mut candidate).expect("save");
  let saved = fs::read_to_string(&parts).expect("saved");
  assert!(saved.contains("token=rotated-secret"), "{saved}");
  // The previous secret is gone from disk; the candidate reveals the new one.
  assert!(!saved.contains("hunter2-secret"), "{saved}");
  let after = effective_singleton(&candidate, ALPHA, true);
  assert_eq!(singleton_token(&after), "rotated-secret");
  // The manager view is still masked and never carries either secret.
  let view = manager.configuration_view();
  let json = serde_json::to_string(&view).expect("view json");
  assert!(!json.contains("rotated-secret"), "{json}");
  assert!(!json.contains("hunter2-secret"), "{json}");
  // Keeping the secret is a no-op semantic edit.
  let mut keep_candidate = manager.compose_configuration().expect("compose");
  let keep = StructuredEdit {
    file: parts.clone(),
    target: EditTarget::Existing {
      plugin_id: plugin_id(ALPHA),
      instance: None,
      array_index: None,
      declaration_order: None,
    },
    change: EditChange::SetSecret {
      field: "token".into(),
      edit: SecretEdit::Keep,
    },
  };
  let diff = keep_candidate.apply_structured(keep).expect("keep secret");
  assert!(!diff.changed);
  assert_eq!(
    singleton_token(&effective_singleton(&keep_candidate, ALPHA, true)),
    "rotated-secret"
  );
}

#[test]
fn an_invalid_kdl_edit_reports_diagnostics_and_keeps_the_old_configuration() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key, trust) = key_and_trust();
  let (main, parts) = write_tree(directory.path());
  let (mut manager, _events) = open_manager(directory.path(), &main, &key, trust);
  run(&manager, install_fixture());
  let before_status = manager.configuration_status();
  let before_view = manager.configuration_view();
  let before_parts = fs::read_to_string(&parts).expect("parts before");

  // A wrong-typed field in the included file is a schema error with file,
  // span, path, and plugin ID.
  write(
    &parts,
    "alpha label=second token=\"hunter2-secret\"\nbeta \"one\" label=7\n",
  );
  let candidate = manager.compose_configuration().expect("compose");
  let diagnostics = manager.validate_configuration(&candidate);
  assert!(!diagnostics.is_empty(), "the wrong type is a diagnostic");
  let diagnostic = diagnostics
    .iter()
    .find(|diagnostic| diagnostic.plugin_id == Some(plugin_id(BETA)))
    .unwrap_or_else(|| panic!("no beta diagnostic: {diagnostics:?}"));
  assert_eq!(diagnostic.file.as_deref(), Some(parts.as_path()));
  assert!(diagnostic.span.is_some(), "{diagnostic:?}");
  assert!(!diagnostic.path.is_empty(), "{diagnostic:?}");
  assert_eq!(diagnostic.severity, fibrae_config::Severity::Error);
  assert!(
    !format!("{diagnostics:?}").contains("hunter2-secret"),
    "{diagnostics:?}"
  );
  // Applying the invalid candidate fails without saving or disturbing the old
  // configuration and runtime.
  let handle = manager
    .apply_configuration(&candidate)
    .expect("apply handle");
  let result = handle.result();
  assert_eq!(result.outcome, OperationOutcome::Failed, "{result:?}");
  assert!(!result.diagnostics.is_empty());
  assert!(!result.history.is_empty());
  assert!(!result.history[0].succeeded);
  let after_status = manager.configuration_status();
  assert_eq!(after_status.applied_hash, before_status.applied_hash);
  assert_eq!(after_status.saved_hash, before_status.saved_hash);
  assert!(!after_status.unsaved);
  let after_view = manager.configuration_view();
  assert_eq!(after_view.semantic_hash, before_view.semantic_hash);
  assert_eq!(after_view.effective, before_view.effective);
  assert_eq!(
    manager
      .plugin_view(&plugin_id(ALPHA))
      .expect("alpha")
      .status,
    PluginStatus::Loaded
  );
  // The invalid candidate cannot be saved and the invalid file is untouched.
  let error = manager
    .save_configuration(&mut { candidate })
    .expect_err("not applied");
  assert_eq!(error.code(), "invalid_request");
  assert!(
    fs::read_to_string(&parts)
      .expect("parts")
      .contains("label=7"),
    "the invalid file is not rewritten"
  );
  // Restoring the valid file recomposes and applies cleanly.
  write(&parts, &before_parts);
  let mut candidate = manager.compose_configuration().expect("compose");
  assert!(manager.validate_configuration(&candidate).is_empty());
  let handle = manager.apply_configuration(&candidate).expect("apply");
  assert_eq!(handle.state(), OperationState::Completed);
  assert_eq!(handle.result().outcome, OperationOutcome::Applied);
  manager.save_configuration(&mut candidate).expect("save");
  assert!(!manager.configuration_status().unsaved);
}

#[test]
fn a_raw_edit_with_the_secret_placeholder_preserves_the_secret() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key, trust) = key_and_trust();
  let (main, parts) = write_tree(directory.path());
  let (mut manager, _events) = open_manager(directory.path(), &main, &key, trust);
  run(&manager, install_fixture());
  let mut candidate = manager.compose_configuration().expect("compose");
  // Replace the included file text, keeping the placeholder for the secret.
  let raw = candidate.read_raw(&parts, false).expect("masked");
  assert!(raw.contains(SECRET_PLACEHOLDER), "{raw}");
  // Change only the label; the placeholder for the secret is left untouched.
  let edited = raw.replace("beta \"one\" label=one", "beta \"one\" label=changed");
  assert_eq!(edited.matches(SECRET_PLACEHOLDER).count(), 2, "{edited}");
  let diff = candidate
    .apply_raw(RawEdit {
      file: parts.clone(),
      text: edited,
      revealed: false,
    })
    .expect("raw edit with an unmodified placeholder");
  assert!(diff.changed);
  // The secret literal is preserved in the candidate and the label changed.
  let revealed = candidate.read_raw(&parts, true).expect("revealed");
  assert!(revealed.contains("token=\"beta-secret\""), "{revealed}");
  assert!(revealed.contains("label=changed"), "{revealed}");
  let handle = manager.apply_configuration(&candidate).expect("apply");
  assert_eq!(handle.state(), OperationState::Completed);
  assert_eq!(handle.result().outcome, OperationOutcome::Applied);
  manager.save_configuration(&mut candidate).expect("save");
  let saved = fs::read_to_string(&parts).expect("saved");
  assert!(saved.contains("token=\"beta-secret\""), "{saved}");
  assert!(saved.contains("label=changed"), "{saved}");
  // A changed placeholder is rejected unless the edit is revealed.
  let mut candidate = manager.compose_configuration().expect("compose");
  let rejected = candidate
    .apply_raw(RawEdit {
      file: parts.clone(),
      text: "alpha label=second token=\"rotated\"\nbeta \"one\" label=changed\n".into(),
      revealed: false,
    })
    .expect_err("changed placeholder");
  let rendered = format!("{rejected:?}");
  assert!(!rendered.contains("rotated"), "{rendered}");
  assert_eq!(
    candidate.read_raw(&parts, true).expect("raw"),
    fs::read_to_string(&parts).expect("parts")
  );
  // A revealed edit writes the secret as-is.
  let diff = candidate
    .apply_raw(RawEdit {
      file: parts.clone(),
      text: "alpha label=second token=\"rotated\"\nbeta \"one\" label=changed\n".into(),
      revealed: true,
    })
    .expect("revealed edit");
  assert!(diff.changed);
  assert_eq!(
    singleton_token(&effective_singleton(&candidate, ALPHA, true)),
    "rotated"
  );
}

#[test]
fn selecting_the_dynamic_provider_for_alpha_switches_the_effective_provider() {
  let directory = tempfile::tempdir().expect("tempdir");
  let (key, trust) = key_and_trust();
  let (main, _parts) = write_tree(directory.path());
  let (manager, _events) = open_manager(directory.path(), &main, &key, trust);
  run(&manager, install_fixture());
  let alpha = plugin_id(ALPHA);
  let dynamic = fibrae_manager::ProviderId::dynamic(
    fibrae_abi::ArtifactId::new(FIXTURE_ARTIFACT).expect("artifact id"),
    alpha.clone(),
  );
  let handle = manager
    .execute(
      Request::SelectProvider {
        plugin_id: alpha.clone(),
        provider: dynamic.clone(),
      },
      None,
    )
    .expect("select provider");
  let result = handle.result();
  assert_eq!(handle.state(), OperationState::Completed);
  assert_eq!(
    result.outcome,
    OperationOutcome::Applied,
    "{:?}",
    result.diagnostics
  );
  assert_eq!(result.operation, "select_provider");
  let view = manager.plugin_view(&alpha).expect("alpha view");
  assert_eq!(view.effective_provider.as_ref(), Some(&dynamic));
  assert_eq!(view.status, PluginStatus::Loaded);
  // The artifact code handle is shared by alpha, beta, and gamma.
  let artifact = fibrae_abi::ArtifactId::new(FIXTURE_ARTIFACT).expect("artifact id");
  assert_eq!(manager.host().handles(&artifact), 1);
  // Selecting the built-in provider back releases the dynamic provider's
  // holder but the shared code handle stays while beta and gamma hold it.
  let builtin = fibrae_manager::ProviderId::builtin(
    fibrae_abi::ArtifactId::new(BUILTIN_ARTIFACT).expect("artifact id"),
    alpha.clone(),
  );
  let result = run(
    &manager,
    Request::SelectProvider {
      plugin_id: alpha.clone(),
      provider: builtin,
    },
  );
  assert_eq!(result.outcome, OperationOutcome::Applied);
  let view = manager.plugin_view(&alpha).expect("alpha view");
  assert_eq!(
    view
      .effective_provider
      .as_ref()
      .map(|provider| provider.source),
    Some(fibrae_manager::ProviderSource::Builtin)
  );
  assert_eq!(manager.host().handles(&artifact), 1);
}
