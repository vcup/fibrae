//! KDL configuration adapter tests: grammar, includes, namespaces, markers,
//! structured and raw edits, and secret placeholders.

#![expect(clippy::expect_used, reason = "tests assert on fixture data")]

use std::fs;
use std::path::{Path, PathBuf};

use fibrae_config::{
  AdditionalFields, ChangeKind, ConfigError, ConfigurationCandidate, ConfigurationFormat,
  EditChange, EditTarget, FieldAssignment, FieldSchema, NodeKind, PluginId, PluginRegistration,
  PluginRegistry, PluginSchema, RawEdit, SecretEdit, StructuredEdit, Value, ValueSchema,
};
use fibrae_kdl::{KdlConfigurationFormat, SECRET_PLACEHOLDER};
use tempfile::TempDir;

fn string_field(name: &str, default: &str) -> FieldSchema {
  FieldSchema::new(
    name,
    ValueSchema::String {
      min_len: None,
      max_len: None,
    },
  )
  .with_default(Value::String(default.into()))
}

fn integer_field(name: &str, default: i64) -> FieldSchema {
  FieldSchema::new(
    name,
    ValueSchema::Integer {
      min: None,
      max: None,
    },
  )
  .with_default(Value::Integer(default))
}

fn boolean_field(name: &str, default: bool) -> FieldSchema {
  FieldSchema::new(name, ValueSchema::Bool).with_default(Value::Bool(default))
}

fn string_sequence_field(name: &str) -> FieldSchema {
  FieldSchema::new(
    name,
    ValueSchema::Sequence {
      items: Box::new(ValueSchema::String {
        min_len: None,
        max_len: None,
      }),
      min_len: None,
      max_len: None,
    },
  )
  .with_default(Value::Sequence(Vec::new()))
}

fn registry() -> PluginRegistry {
  let tls = PluginSchema::new(
    vec![string_field("cert", ""), string_field("key", "").secret()],
    AdditionalFields::Deny,
  );
  let webui = PluginSchema::new(
    vec![
      boolean_field("enabled", false),
      integer_field("port", 8080),
      string_field("token", "").secret(),
      string_field("name", "web"),
      string_field("mode", "auto").property_only(),
      string_field("log", "info").child_only(),
    ],
    AdditionalFields::Deny,
  );
  let filter = PluginSchema::new(
    vec![
      integer_field("gain", 0),
      string_field("host", "localhost"),
      string_sequence_field("tags"),
      FieldSchema::new(
        "tls",
        ValueSchema::Mapping {
          fields: vec![string_field("cert", ""), string_field("key", "").secret()],
          additional: AdditionalFields::Deny,
        },
      )
      .with_default(Value::Mapping(fibrae_config::Mapping::new())),
    ],
    AdditionalFields::Deny,
  );
  let core = PluginSchema::new(vec![integer_field("workers", 1)], AdditionalFields::Deny);
  let panel = PluginSchema::new(vec![string_field("theme", "dark")], AdditionalFields::Deny);
  let hooks = PluginSchema::new(vec![string_field("name", "")], AdditionalFields::Deny);
  let extras = PluginSchema::new(vec![string_field("note", "")], AdditionalFields::Allow);
  let _ = tls;
  let registrations = vec![
    registration("webui", NodeKind::Singleton, Some(webui)),
    registration("audio.filter", NodeKind::Dictionary, Some(filter)),
    registration("audio.core", NodeKind::Singleton, Some(core)),
    registration("audio.ui.panel", NodeKind::Singleton, Some(panel)),
    registration("hooks", NodeKind::Array, Some(hooks)),
    registration("extras", NodeKind::Singleton, Some(extras)),
  ];
  PluginRegistry::new(registrations).expect("registry builds")
}

fn registration(id: &str, node_kind: NodeKind, schema: Option<PluginSchema>) -> PluginRegistration {
  let mut registration = PluginRegistration::new(id).expect("valid plugin id");
  registration.node_kind = Some(node_kind);
  registration.schema = schema;
  registration
}

fn write(directory: &Path, name: &str, text: &str) -> PathBuf {
  let path = directory.join(name);
  if let Some(parent) = path.parent() {
    fs::create_dir_all(parent).expect("create parent");
  }
  fs::write(&path, text).expect("write fixture");
  path
}

fn compose_candidate(directory: &Path, roots: &[&str]) -> Box<dyn ConfigurationCandidate> {
  let paths: Vec<PathBuf> = roots.iter().map(|name| directory.join(name)).collect();
  KdlConfigurationFormat::new()
    .compose(&paths, &registry())
    .expect("compose")
}

fn codes(candidate: &dyn ConfigurationCandidate) -> Vec<String> {
  candidate
    .composition()
    .diagnostics()
    .iter()
    .map(|diagnostic| diagnostic.code.clone())
    .collect()
}

#[test]
fn root_files_require_a_version_header() {
  let directory = TempDir::new().expect("temp dir");
  let path = write(directory.path(), "main.kdl", "webui\n");
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert_eq!(codes(candidate.as_ref()), ["version"]);
  assert!(candidate.composition().has_errors());

  let path_missing = write(directory.path(), "missing.kdl", "// comment\nwebui\n");
  let candidate = compose_candidate(directory.path(), &["missing.kdl"]);
  assert_eq!(codes(candidate.as_ref()), ["version"]);

  let _ = path;
  let _ = path_missing;
}

#[test]
fn version_must_be_first_and_exactly_one() {
  let directory = TempDir::new().expect("temp dir");
  write(directory.path(), "ok.kdl", "version 1\nwebui port=9000\n");
  let candidate = compose_candidate(directory.path(), &["ok.kdl"]);
  assert!(candidate.composition().diagnostics().is_empty());

  for source in [
    "webui\nversion 1\n",
    "version 2\nwebui\n",
    "version 1 1\nwebui\n",
    "version \"1\"\nwebui\n",
    "version 1 {\n}\n",
    "version 1 port=1\nwebui\n",
  ] {
    write(directory.path(), "bad.kdl", source);
    let candidate = compose_candidate(directory.path(), &["bad.kdl"]);
    let found = codes(candidate.as_ref());
    assert!(
      found.contains(&"version".to_owned()),
      "{source:?} -> {found:?}"
    );
  }
}

#[test]
fn included_files_may_omit_version_but_must_place_it_first() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\ninclude \"child.kdl\"\n",
  );
  write(directory.path(), "child.kdl", "webui port=9000\n");
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(candidate.composition().diagnostics().is_empty());
  assert_eq!(
    candidate
      .composition()
      .effective_value(&PluginId::parse("webui").expect("id"), None, None, false)
      .expect("webui")
      .get(&fibrae_config::ConfigPath::key("port")),
    Ok(&Value::Integer(9000))
  );

  write(
    directory.path(),
    "child.kdl",
    "version 1\nwebui port=9001\n",
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(candidate.composition().diagnostics().is_empty());

  write(directory.path(), "child.kdl", "webui\nversion 1\n");
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(codes(candidate.as_ref()).contains(&"version".to_owned()));

  write(directory.path(), "child.kdl", "version 2\nwebui\n");
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(codes(candidate.as_ref()).contains(&"version".to_owned()));
}

#[test]
fn version_and_include_are_rejected_inside_plugin_nodes() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\nwebui {\n  version 1\n  include \"x.kdl\"\n  log info\n}\n",
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let found = codes(candidate.as_ref());
  assert!(found.contains(&"version".to_owned()), "{found:?}");
  assert!(found.contains(&"include".to_owned()), "{found:?}");
}

#[test]
fn namespace_blocks_group_plugin_nodes_and_merge() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\naudio {\n  filter \"main\" gain=3\n  ui {\n    panel\n  }\n}\naudio {\n  core\n}\n",
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(candidate.composition().diagnostics().is_empty());
  let chains = candidate.composition().declaration_chains();
  assert!(
    chains
      .iter()
      .any(|chain| chain.plugin_id.as_str() == "audio.filter"
        && chain.instance.as_deref() == Some("main")),
    "{chains:?}"
  );
  assert!(
    chains
      .iter()
      .any(|chain| chain.plugin_id.as_str() == "audio.ui.panel"),
    "{chains:?}"
  );
  assert!(
    chains
      .iter()
      .any(|chain| chain.plugin_id.as_str() == "audio.core"),
    "{chains:?}"
  );
}

#[test]
fn namespace_blocks_reject_arguments_and_properties() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\naudio \"x\" port=1 {\n  core\n}\n",
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(codes(candidate.as_ref()).contains(&"namespace".to_owned()));
  // Children are still walked so declarations are not silently lost.
  assert!(
    candidate
      .composition()
      .declaration_chains()
      .iter()
      .any(|chain| chain.plugin_id.as_str() == "audio.core")
  );
}

#[test]
fn there_are_no_plugin_or_group_wrappers() {
  let directory = TempDir::new().expect("temp dir");
  // `plugin` and `group` are not grammar: as unregistered node names they are
  // ordinary opaque nodes whose subtrees are opaque, so nothing inside is a
  // declaration.
  write(
    directory.path(),
    "main.kdl",
    "version 1\nplugin {\n  webui port=1\n}\ngroup {\n  webui port=2\n}\n",
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(
    candidate.composition().diagnostics().is_empty(),
    "{:?}",
    candidate.composition().diagnostics()
  );
  assert!(candidate.composition().declaration_chains().is_empty());
  assert_eq!(
    candidate
      .composition()
      .missing_plugins()
      .iter()
      .map(PluginId::as_str)
      .collect::<Vec<_>>(),
    ["group", "plugin"]
  );
}

#[test]
fn override_insert_and_remove_are_not_special_syntax() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\noverride {\n  webui port=1\n}\ninsert {\n  webui port=2\n}\nremove {\n  webui\n}\n",
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(
    candidate.composition().diagnostics().is_empty(),
    "{:?}",
    candidate.composition().diagnostics()
  );
  assert!(candidate.composition().declaration_chains().is_empty());
  let missing: Vec<&str> = candidate
    .composition()
    .missing_plugins()
    .iter()
    .map(PluginId::as_str)
    .collect();
  assert_eq!(missing, ["insert", "override", "remove"]);
}

#[test]
fn there_is_no_include_once_syntax() {
  let directory = TempDir::new().expect("temp dir");
  write(directory.path(), "part.kdl", "webui port=1\n");
  write(
    directory.path(),
    "main.kdl",
    "version 1\ninclude_once \"part.kdl\"\n",
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  // An `include_once` node is not an include: it stays opaque and the file is
  // not expanded, so no declaration resolves.
  assert!(candidate.composition().declaration_chains().is_empty());
  assert!(
    candidate
      .composition()
      .source_set()
      .files
      .iter()
      .all(|file| file.path.ends_with("main.kdl")),
    "{:?}",
    candidate.composition().source_set().files
  );
  assert_eq!(
    candidate
      .composition()
      .missing_plugins()
      .iter()
      .map(PluginId::as_str)
      .collect::<Vec<_>>(),
    ["include_once"]
  );
}

#[test]
fn include_inside_an_opaque_subtree_is_not_expanded() {
  let directory = TempDir::new().expect("temp dir");
  write(directory.path(), "part.kdl", "webui port=1\n");
  write(
    directory.path(),
    "main.kdl",
    "version 1\nunknown {\n  include \"part.kdl\"\n}\n",
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(candidate.composition().declaration_chains().is_empty());
  assert_eq!(candidate.composition().source_set().files.len(), 1);
  assert_eq!(
    candidate
      .composition()
      .missing_plugins()
      .iter()
      .map(PluginId::as_str)
      .collect::<Vec<_>>(),
    ["unknown"]
  );
}

#[test]
fn dotted_node_names_are_opaque() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\naudio.filter \"x\"\n",
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(candidate.composition().diagnostics().is_empty());
  assert!(candidate.composition().declaration_chains().is_empty());
}

#[test]
fn unregistered_nodes_are_opaque_and_reported_missing() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\nunknown {\n  child 1\n}\n",
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(candidate.composition().diagnostics().is_empty());
  assert_eq!(
    candidate
      .composition()
      .missing_plugins()
      .iter()
      .map(PluginId::as_str)
      .collect::<Vec<_>>(),
    ["unknown"]
  );
}

#[test]
fn includes_expand_in_order_and_may_be_relative_or_absolute() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\nwebui port=1\ninclude \"parts/a.kdl\"\ninclude \"parts/b.kdl\"\n",
  );
  write(
    directory.path(),
    "parts/a.kdl",
    "audio {\n  core workers=2\n}\n",
  );
  let absolute = directory.path().join("parts/c.kdl");
  write(directory.path(), "parts/c.kdl", "hooks name=absolute\n");
  write(
    directory.path(),
    "parts/b.kdl",
    &format!("include \"{}\"\nwebui port=2\n", absolute.display()),
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(
    candidate.composition().diagnostics().is_empty(),
    "{:?}",
    candidate.composition().diagnostics()
  );
  let files = &candidate.composition().source_set().files;
  let names: Vec<String> = files
    .iter()
    .map(|file| {
      file
        .path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
    })
    .collect();
  assert_eq!(names, ["main.kdl", "a.kdl", "b.kdl", "c.kdl"]);
  assert!(files[1].include_site.is_some());
  assert!(files[0].include_site.is_none());
  // Order: main's webui port=1, then a.kdl's audio.core, then c.kdl's hooks,
  // then b.kdl's webui port=2.
  let mut orders: Vec<usize> = candidate
    .composition()
    .declaration_chains()
    .iter()
    .flat_map(|chain| chain.declarations.iter().map(|item| item.order))
    .collect();
  orders.sort_unstable();
  assert_eq!(orders, [0, 1, 2, 3]);
}

#[test]
fn namespace_includes_keep_the_namespace_prefix() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\naudio {\n  include \"parts.kdl\"\n}\n",
  );
  write(
    directory.path(),
    "parts.kdl",
    "filter \"x\" gain=1\ncore workers=2\n",
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(
    candidate.composition().diagnostics().is_empty(),
    "{:?}",
    candidate.composition().diagnostics()
  );
  let chains = candidate.composition().declaration_chains();
  assert!(
    chains
      .iter()
      .any(|chain| chain.plugin_id.as_str() == "audio.filter"),
    "{chains:?}"
  );
  assert!(
    chains
      .iter()
      .any(|chain| chain.plugin_id.as_str() == "audio.core"),
    "{chains:?}"
  );
}

#[test]
fn cyclic_includes_are_skipped_with_a_warning() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\ninclude \"a.kdl\"\nwebui\n",
  );
  write(
    directory.path(),
    "a.kdl",
    "include \"main.kdl\"\ninclude \"b.kdl\"\n",
  );
  write(directory.path(), "b.kdl", "audio {\n  core\n}\n");
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let diagnostics = candidate.composition().diagnostics();
  let cycle: Vec<_> = diagnostics
    .iter()
    .filter(|item| item.code == "cycle")
    .collect();
  eprintln!("DIAG {diagnostics:?}");
  eprintln!("CHAINS {:?}", candidate.composition().declaration_chains());
  assert_eq!(cycle.len(), 1, "{diagnostics:?}");
  assert_eq!(cycle[0].severity, fibrae_config::Severity::Warning);
  assert!(!candidate.composition().has_errors());
  assert!(
    candidate
      .composition()
      .declaration_chains()
      .iter()
      .any(|chain| chain.plugin_id.as_str() == "audio.core")
  );
}

#[test]
fn non_cyclic_repeated_includes_expand_each_time() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\ninclude \"a.kdl\"\ninclude \"a.kdl\"\n",
  );
  write(directory.path(), "a.kdl", "hooks name=one\n");
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(candidate.composition().diagnostics().is_empty());
  assert_eq!(candidate.composition().source_set().files.len(), 3);
  let hooks = candidate
    .composition()
    .declaration_chains()
    .iter()
    .find(|chain| chain.plugin_id.as_str() == "hooks")
    .expect("hooks chain");
  assert_eq!(hooks.declarations.len(), 2);
}

#[test]
fn wildcards_match_sorted_entries_including_hidden_and_symlinks() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\ninclude \"parts/*\"\n",
  );
  write(directory.path(), "parts/b.kdl", "webui port=2\n");
  write(directory.path(), "parts/a.kdl", "webui port=1\n");
  write(directory.path(), "parts/.hidden.kdl", "webui port=0\n");
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(
    candidate.composition().diagnostics().is_empty(),
    "{:?}",
    candidate.composition().diagnostics()
  );
  let names: Vec<String> = candidate
    .composition()
    .source_set()
    .files
    .iter()
    .skip(1)
    .map(|file| {
      file
        .path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
    })
    .collect();
  assert_eq!(names, [".hidden.kdl", "a.kdl", "b.kdl"]);
}

#[cfg(unix)]
#[test]
fn wildcards_include_symlinks() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\ninclude \"parts/*\"\n",
  );
  write(directory.path(), "target.kdl", "webui port=4\n");
  fs::create_dir_all(directory.path().join("parts")).expect("create parts");
  std::os::unix::fs::symlink(
    directory.path().join("target.kdl"),
    directory.path().join("parts/link.kdl"),
  )
  .expect("create symlink");
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(
    candidate.composition().diagnostics().is_empty(),
    "{:?}",
    candidate.composition().diagnostics()
  );
  assert_eq!(candidate.composition().source_set().files.len(), 2);
}

#[test]
fn wildcard_with_no_matches_contributes_nothing() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\ninclude \"none/*\"\nwebui\n",
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(candidate.composition().diagnostics().is_empty());
  assert_eq!(candidate.composition().source_set().files.len(), 1);
}

#[test]
fn wildcard_matching_a_directory_is_an_error() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\ninclude \"parts/*\"\n",
  );
  write(directory.path(), "parts/a.kdl", "webui\n");
  write(directory.path(), "parts/sub/c.kdl", "webui\n");
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let found = codes(candidate.as_ref());
  assert!(found.contains(&"missing_file".to_owned()), "{found:?}");
}

#[test]
fn explicit_missing_or_non_file_includes_are_errors() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\ninclude \"missing.kdl\"\ninclude \"parts\"\n",
  );
  write(directory.path(), "parts/a.kdl", "webui\n");
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let found = codes(candidate.as_ref());
  assert_eq!(
    found.iter().filter(|code| *code == "missing_file").count(),
    2,
    "{found:?}"
  );
}

#[test]
fn only_a_final_star_component_is_a_wildcard() {
  let directory = TempDir::new().expect("temp dir");
  // Each of these paths is literal: the entries exist with those exact names.
  let names = ["**.kdl", "?.kdl", "[abc].kdl", "parts/*.kdl", "*.kdl.bak"];
  write(directory.path(), "main.kdl", "version 1\n");
  for (index, name) in names.iter().enumerate() {
    write(
      directory.path(),
      name,
      &format!("webui port={}\n", index + 1),
    );
  }
  let include_text = names
    .iter()
    .map(|name| format!("include \"{name}\"\n"))
    .collect::<String>();
  write(
    directory.path(),
    "main.kdl",
    &format!("version 1\n{include_text}"),
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(
    candidate.composition().diagnostics().is_empty(),
    "{:?}",
    candidate.composition().diagnostics()
  );
  // Each literal include expands exactly one file, in declaration order.
  assert_eq!(
    candidate.composition().source_set().files.len(),
    1 + names.len()
  );
  let webui = candidate
    .composition()
    .declaration_chains()
    .iter()
    .find(|chain| chain.plugin_id.as_str() == "webui")
    .expect("webui chain");
  assert_eq!(webui.declarations.len(), names.len());
  let orders: Vec<usize> = webui
    .declarations
    .iter()
    .map(|declaration| declaration.order)
    .collect();
  assert_eq!(orders, (0..names.len()).collect::<Vec<_>>());
  // Every file contributed exactly one declaration and the last is effective.
  assert!(
    webui.declarations[..names.len() - 1]
      .iter()
      .all(|declaration| !declaration.effective)
  );
  assert!(webui.declarations[names.len() - 1].effective);
}

#[test]
fn a_literal_filename_containing_a_star_is_matched_literally() {
  let directory = TempDir::new().expect("temp dir");
  // A file named `weird*.kdl` is a literal include path, not a wildcard: the
  // final component is not exactly `*`.
  write(directory.path(), "weird*.kdl", "webui port=7\n");
  write(
    directory.path(),
    "main.kdl",
    "version 1\ninclude \"weird*.kdl\"\n",
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(
    candidate.composition().diagnostics().is_empty(),
    "{:?}",
    candidate.composition().diagnostics()
  );
  assert_eq!(candidate.composition().source_set().files.len(), 2);
  let webui = candidate
    .composition()
    .declaration_chains()
    .iter()
    .find(|chain| chain.plugin_id.as_str() == "webui")
    .expect("webui chain");
  assert_eq!(webui.declarations.len(), 1);
  // The literal wildcard-looking file is not expanded as a directory wildcard.
  write(
    directory.path(),
    "main.kdl",
    "version 1\ninclude \"weird*\"\n",
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let found = codes(candidate.as_ref());
  assert!(found.contains(&"missing_file".to_owned()), "{found:?}");
}

#[test]
fn include_grammar_requires_one_string_argument_and_no_children() {
  let directory = TempDir::new().expect("temp dir");
  write(directory.path(), "child.kdl", "webui\n");
  for source in [
    "version 1\ninclude\n",
    "version 1\ninclude 1\n",
    "version 1\ninclude \"child.kdl\" \"other.kdl\"\n",
    "version 1\ninclude \"child.kdl\" port=1\n",
    "version 1\ninclude \"child.kdl\" {\n}\n",
  ] {
    write(directory.path(), "main.kdl", source);
    let candidate = compose_candidate(directory.path(), &["main.kdl"]);
    assert!(
      codes(candidate.as_ref()).contains(&"include".to_owned()),
      "{source:?} -> {:?}",
      codes(candidate.as_ref())
    );
  }
}

#[test]
fn include_depth_is_limited_to_64() {
  let directory = TempDir::new().expect("temp dir");
  for depth in 0..66 {
    let next = depth + 1;
    let text = if next < 66 {
      format!("include \"f{next}.kdl\"\n")
    } else {
      String::new()
    };
    write(directory.path(), &format!("f{depth}.kdl"), &text);
  }
  write(
    directory.path(),
    "main.kdl",
    "version 1\ninclude \"f1.kdl\"\n",
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let found = codes(candidate.as_ref());
  assert!(found.contains(&"depth".to_owned()), "{found:?}");
}

#[test]
fn structured_set_field_uses_declared_placement_and_updates_property() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(directory.path(), "main.kdl", "version 1\nwebui port=8080\n");
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let edit = structured(
    &main,
    existing("webui"),
    EditChange::SetField {
      field: "port".into(),
      value: Value::Integer(9090),
      placement: None,
    },
  );
  candidate.apply_structured(edit).expect("edit");
  assert_eq!(
    candidate.read_raw(&main, true).expect("raw"),
    "version 1\nwebui port=9090\n"
  );

  let edit = structured(
    &main,
    existing("webui"),
    EditChange::SetField {
      field: "mode".into(),
      value: Value::String("manual".into()),
      placement: None,
    },
  );
  candidate.apply_structured(edit).expect("edit");
  assert_eq!(
    candidate.read_raw(&main, true).expect("raw"),
    "version 1\nwebui port=9090 mode=manual\n"
  );

  let edit = structured(
    &main,
    existing("webui"),
    EditChange::SetField {
      field: "log".into(),
      value: Value::String("debug".into()),
      placement: None,
    },
  );
  candidate.apply_structured(edit).expect("edit");
  assert_eq!(
    candidate.read_raw(&main, true).expect("raw"),
    "version 1\nwebui port=9090 mode=manual {\n  log debug\n}\n"
  );
}

#[test]
fn structured_create_makes_namespace_blocks_and_markers() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(directory.path(), "main.kdl", "version 1\n");
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let edit = structured(
    &main,
    new_target("audio.ui.panel", None),
    EditChange::Create {
      fields: vec![FieldAssignment {
        name: "theme".into(),
        value: Value::String("light".into()),
      }],
    },
  );
  let diff = candidate.apply_structured(edit).expect("create");
  assert!(diff.changed, "{diff:?}");
  assert!(
    diff
      .changes
      .iter()
      .any(|change| change.kind == ChangeKind::Added || change.kind == ChangeKind::Changed),
    "{diff:?}"
  );
  let text = candidate.read_raw(&main, true).expect("raw");
  assert_eq!(
    text,
    "version 1\naudio {\n  // namespace: audio\n  ui {\n    // namespace: audio.ui\n    panel theme=light\n  }\n}\n"
  );
  candidate.save().expect("save");
  assert_eq!(fs::read_to_string(&main).expect("saved"), text);
}

#[test]
fn structured_create_uses_the_target_file_and_adds_no_include_edge() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\ninclude \"extra.kdl\"\n",
  );
  let extra = write(directory.path(), "extra.kdl", "");
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let edit = structured(
    &extra,
    new_target("webui", None),
    EditChange::Create { fields: Vec::new() },
  );
  candidate.apply_structured(edit).expect("create");
  let main_text = candidate
    .read_raw(&directory.path().join("main.kdl"), true)
    .expect("raw");
  assert_eq!(main_text, "version 1\ninclude \"extra.kdl\"\n");
  let extra_text = candidate.read_raw(&extra, true).expect("raw");
  assert_eq!(extra_text, "webui\n");
  assert_eq!(candidate.composition().source_set().files.len(), 2);
}

#[test]
fn structured_delete_removes_the_declaration_and_keeps_the_block() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(
    directory.path(),
    "main.kdl",
    "version 1\naudio {\n  // namespace: audio\n  filter \"a\" gain=1\n  core\n}\n",
  );
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let edit = structured(
    &main,
    EditTarget::Existing {
      plugin_id: PluginId::parse("audio.filter").expect("id"),
      instance: Some("a".into()),
      array_index: None,
      declaration_order: None,
    },
    EditChange::Delete,
  );
  let diff = candidate.apply_structured(edit).expect("delete");
  assert!(diff.changed);
  let text = candidate.read_raw(&main, true).expect("raw");
  assert_eq!(
    text,
    "version 1\naudio {\n  // namespace: audio\n  core\n}\n"
  );
  candidate.save().expect("save");
}

#[test]
fn structured_delete_of_the_effective_declaration_reveals_the_previous_one() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(directory.path(), "main.kdl", "version 1\nwebui port=1\n");
  let extra = write(directory.path(), "extra.kdl", "webui port=2\n");
  write(
    directory.path(),
    "main.kdl",
    "version 1\nwebui port=1\ninclude \"extra.kdl\"\n",
  );
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  // Two declarations across files; the included one is effective.
  let webui = candidate
    .composition()
    .declaration_chains()
    .iter()
    .find(|chain| chain.plugin_id.as_str() == "webui")
    .expect("webui chain");
  assert_eq!(webui.declarations.len(), 2);
  assert!(!webui.declarations[0].effective);
  assert!(webui.declarations[1].effective);
  assert_eq!(webui.declarations[0].file, main);
  assert_eq!(webui.declarations[1].file, extra);
  let effective_port = |candidate: &dyn ConfigurationCandidate| -> Value {
    match candidate
      .composition()
      .effective_configuration(&PluginId::parse("webui").expect("id"), false)
      .expect("effective")
    {
      fibrae_config::EffectiveConfiguration::Singleton(value) => value
        .get(&fibrae_config::ConfigPath::key("port"))
        .expect("port")
        .clone(),
      other => panic!("unexpected effective shape: {other:?}"),
    }
  };
  assert_eq!(effective_port(candidate.as_ref()), Value::Integer(2));
  // Deleting the effective declaration reveals the previous declaration.
  let delete = structured(&extra, existing("webui"), EditChange::Delete);
  let diff = candidate.apply_structured(delete).expect("delete");
  assert!(diff.changed, "{diff:?}");
  assert_eq!(candidate.read_raw(&extra, true).expect("extra"), "");
  assert_eq!(effective_port(candidate.as_ref()), Value::Integer(1));
  let webui = candidate
    .composition()
    .declaration_chains()
    .iter()
    .find(|chain| chain.plugin_id.as_str() == "webui")
    .expect("webui chain");
  assert_eq!(webui.declarations.len(), 1);
  assert!(webui.declarations[0].effective);
  assert_eq!(webui.declarations[0].file, main);
  // Deleting the sole remaining declaration reveals the schema default.
  let delete = structured(&main, existing("webui"), EditChange::Delete);
  candidate.apply_structured(delete).expect("delete");
  assert_eq!(effective_port(candidate.as_ref()), Value::Integer(8080));
  let webui = candidate
    .composition()
    .declaration_chains()
    .iter()
    .find(|chain| chain.plugin_id.as_str() == "webui");
  assert!(webui.is_none(), "{webui:?}");
}

#[test]
fn structured_delete_of_a_singleton_reveals_the_schema_default() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(
    directory.path(),
    "main.kdl",
    "version 1\nwebui port=9000 name=only\n",
  );
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let delete = structured(&main, existing("webui"), EditChange::Delete);
  candidate.apply_structured(delete).expect("delete");
  assert_eq!(
    candidate.read_raw(&main, true).expect("main"),
    "version 1\n"
  );
  let effective = candidate
    .composition()
    .effective_configuration(&PluginId::parse("webui").expect("id"), false)
    .expect("effective");
  let fibrae_config::EffectiveConfiguration::Singleton(value) = effective else {
    panic!("webui is a singleton");
  };
  assert_eq!(
    value.get(&fibrae_config::ConfigPath::key("port")),
    Ok(&Value::Integer(8080))
  );
  assert_eq!(
    value.get(&fibrae_config::ConfigPath::key("name")),
    Ok(&Value::String("web".into()))
  );
  assert!(
    candidate
      .composition()
      .declaration_chains()
      .iter()
      .all(|chain| chain.plugin_id.as_str() != "webui")
  );
  // The default was computed on read: no node was materialized in the
  // candidate's file text, and the file on disk is untouched until save.
  let text = candidate.read_raw(&main, true).expect("main");
  assert_eq!(text, "version 1\n");
  assert!(!text.contains("webui"), "{text}");
  assert!(fs::read_to_string(&main).expect("main").contains("webui"));
}

#[test]
fn structured_edit_refuses_lossy_sources() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(
    directory.path(),
    "main.kdl",
    "version 1\nwebui { } // tail\n",
  );
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let edit = structured(
    &main,
    existing("webui"),
    EditChange::SetField {
      field: "port".into(),
      value: Value::Integer(1),
      placement: None,
    },
  );
  let error = candidate.apply_structured(edit).expect_err("lossy refused");
  assert_eq!(error.code(), "unsupported", "{error:?}");
  assert_eq!(
    candidate.read_raw(&main, true).expect("raw"),
    "version 1\nwebui { } // tail\n"
  );
}

#[test]
fn structured_edits_reject_invalid_values_and_leave_the_candidate_unchanged() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(directory.path(), "main.kdl", "version 1\nwebui port=8080\n");
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let before = candidate.composition().semantic_hash();
  let edit = structured(
    &main,
    existing("webui"),
    EditChange::SetField {
      field: "port".into(),
      value: Value::String("nope".into()),
      placement: None,
    },
  );
  let error = candidate.apply_structured(edit).expect_err("bad value");
  match error {
    ConfigError::Validation(diagnostics) => {
      assert_eq!(diagnostics[0].code, "type");
    }
    other => panic!("unexpected error: {other:?}"),
  }
  assert_eq!(candidate.composition().semantic_hash(), before);
  assert_eq!(
    candidate.read_raw(&main, true).expect("raw"),
    "version 1\nwebui port=8080\n"
  );
}

#[test]
fn structured_create_can_assign_a_dictionary_instance() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(directory.path(), "main.kdl", "version 1\n");
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let edit = structured(
    &main,
    new_target("audio.filter", Some("main")),
    EditChange::Create {
      fields: vec![FieldAssignment {
        name: "gain".into(),
        value: Value::Integer(4),
      }],
    },
  );
  candidate.apply_structured(edit).expect("create");
  let text = candidate.read_raw(&main, true).expect("raw");
  assert!(text.contains("filter main gain=4"), "{text}");
}

#[test]
fn both_forms_are_reported() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\nwebui port=1 {\n  port 2\n}\n",
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert!(codes(candidate.as_ref()).contains(&"both_forms".to_owned()));
}

#[test]
fn structured_secret_edits_support_set_and_clear() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(directory.path(), "main.kdl", "version 1\nwebui token=old\n");
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let edit = structured(
    &main,
    existing("webui"),
    EditChange::SetSecret {
      field: "token".into(),
      edit: SecretEdit::Set("new".into()),
    },
  );
  candidate.apply_structured(edit).expect("set secret");
  let text = candidate.read_raw(&main, true).expect("raw");
  assert_eq!(text, "version 1\nwebui token=new\n");
  assert_eq!(
    candidate.read_raw(&main, false).expect("masked"),
    format!("version 1\nwebui token=\"{SECRET_PLACEHOLDER}\"\n")
  );

  let keep = structured(
    &main,
    existing("webui"),
    EditChange::SetSecret {
      field: "token".into(),
      edit: SecretEdit::Keep,
    },
  );
  let diff = candidate.apply_structured(keep).expect("keep");
  assert!(!diff.changed);
  assert_eq!(candidate.read_raw(&main, true).expect("raw"), text);

  let clear = structured(
    &main,
    existing("webui"),
    EditChange::SetSecret {
      field: "token".into(),
      edit: SecretEdit::Clear,
    },
  );
  candidate.apply_structured(clear).expect("clear");
  assert_eq!(
    candidate.read_raw(&main, true).expect("raw"),
    "version 1\nwebui\n"
  );
}

#[test]
fn structured_remove_field_removes_properties_and_children() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(
    directory.path(),
    "main.kdl",
    "version 1\nwebui port=8080 {\n  log debug\n}\n",
  );
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let edit = structured(
    &main,
    existing("webui"),
    EditChange::RemoveField {
      field: "port".into(),
    },
  );
  candidate.apply_structured(edit).expect("remove property");
  let edit = structured(
    &main,
    existing("webui"),
    EditChange::RemoveField {
      field: "log".into(),
    },
  );
  candidate.apply_structured(edit).expect("remove child");
  let text = candidate.read_raw(&main, true).expect("raw");
  assert!(!text.contains("port"), "{text}");
  assert!(!text.contains("log"), "{text}");
  assert_eq!(
    candidate
      .composition()
      .effective_value(&PluginId::parse("webui").expect("id"), None, None, false)
      .expect("webui")
      .get(&fibrae_config::ConfigPath::key("port")),
    Ok(&Value::Integer(8080)),
    "schema default applies"
  );
}

fn structured(file: &Path, target: EditTarget, change: EditChange) -> StructuredEdit {
  StructuredEdit {
    file: file.to_path_buf(),
    target,
    change,
  }
}

fn existing(plugin_id: &str) -> EditTarget {
  EditTarget::Existing {
    plugin_id: PluginId::parse(plugin_id).expect("id"),
    instance: None,
    array_index: None,
    declaration_order: None,
  }
}

fn existing_instance(plugin_id: &str, instance: &str) -> EditTarget {
  EditTarget::Existing {
    plugin_id: PluginId::parse(plugin_id).expect("id"),
    instance: Some(instance.to_owned()),
    array_index: None,
    declaration_order: None,
  }
}

fn new_target(plugin_id: &str, instance: Option<&str>) -> EditTarget {
  EditTarget::New {
    plugin_id: PluginId::parse(plugin_id).expect("id"),
    instance: instance.map(str::to_owned),
  }
}

#[test]
fn read_raw_masks_secrets_and_reveal_returns_the_source() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(
    directory.path(),
    "main.kdl",
    "version 1\nwebui port=8080 token=s3cr3t name=web\n",
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let masked = candidate.read_raw(&main, false).expect("masked");
  assert_eq!(
    masked,
    "version 1\nwebui port=8080 token=\"<fibrae:secret>\" name=web\n"
  );
  assert!(!masked.contains("s3cr3t"), "{masked}");
  let revealed = candidate.read_raw(&main, true).expect("revealed");
  assert_eq!(revealed, fs::read_to_string(&main).expect("source"));
}

#[test]
fn raw_edit_with_an_unmodified_placeholder_preserves_the_secret_literal() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(
    directory.path(),
    "main.kdl",
    "version 1\nwebui port=8080 token=\"s3cr3t\"\n",
  );
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let edit = RawEdit {
    file: main.clone(),
    text: "version 1\nwebui port=9090 token=\"<fibrae:secret>\"\n".into(),
    revealed: false,
  };
  let diff = candidate.apply_raw(edit).expect("raw edit");
  assert!(diff.changed);
  let text = candidate.read_raw(&main, true).expect("raw");
  assert_eq!(text, "version 1\nwebui port=9090 token=\"s3cr3t\"\n");
  assert_eq!(
    candidate
      .composition()
      .effective_value(&PluginId::parse("webui").expect("id"), None, None, true)
      .expect("webui")
      .get(&fibrae_config::ConfigPath::key("token")),
    Ok(&Value::String("s3cr3t".into()))
  );
}

#[test]
fn raw_edit_rejects_changed_removed_and_new_placeholders() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(
    directory.path(),
    "main.kdl",
    "version 1\nwebui token=\"s3cr3t\"\n",
  );
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  for (text, label) in [
    ("version 1\nwebui token=\"other\"\n", "changed"),
    ("version 1\nwebui\n", "removed"),
    (
      "version 1\nwebui token=\"<fibrae:secret>\"\n",
      "unchanged placeholder is fine",
    ),
  ] {
    let edit = RawEdit {
      file: main.clone(),
      text: text.into(),
      revealed: false,
    };
    let result = candidate.apply_raw(edit);
    if label == "unchanged placeholder is fine" {
      result.expect("unchanged placeholder");
    } else {
      let error = result.expect_err(label);
      match error {
        ConfigError::Validation(diagnostics) => {
          assert!(
            diagnostics.iter().any(|item| item.code == "placeholder"),
            "{label}: {diagnostics:?}"
          );
        }
        other => panic!("{label}: unexpected error {other:?}"),
      }
    }
  }
  assert_eq!(
    candidate.read_raw(&main, true).expect("raw"),
    "version 1\nwebui token=\"s3cr3t\"\n"
  );
}

#[test]
fn raw_edit_rejects_a_new_placeholder_for_an_absent_secret() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(directory.path(), "main.kdl", "version 1\nwebui\n");
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let edit = RawEdit {
    file: main.clone(),
    text: "version 1\nwebui token=\"<fibrae:secret>\"\n".into(),
    revealed: false,
  };
  let error = candidate.apply_raw(edit).expect_err("new placeholder");
  match error {
    ConfigError::Validation(diagnostics) => {
      assert_eq!(diagnostics[0].code, "placeholder");
    }
    other => panic!("unexpected error: {other:?}"),
  }
  assert_eq!(
    candidate.read_raw(&main, true).expect("raw"),
    "version 1\nwebui\n"
  );
}

#[test]
fn raw_edit_with_reveal_writes_secret_changes_as_is() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(
    directory.path(),
    "main.kdl",
    "version 1\nwebui token=\"s3cr3t\"\n",
  );
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let edit = RawEdit {
    file: main.clone(),
    text: "version 1\nwebui token=\"rotated\"\n".into(),
    revealed: true,
  };
  candidate.apply_raw(edit).expect("revealed edit");
  assert_eq!(
    candidate.read_raw(&main, true).expect("raw"),
    "version 1\nwebui token=\"rotated\"\n"
  );
}

#[test]
fn raw_edit_does_not_correct_namespace_markers() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(
    directory.path(),
    "main.kdl",
    "version 1\naudio {\n  // namespace: audio\n  filter \"a\" gain=1\n}\n",
  );
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let edit = RawEdit {
    file: main.clone(),
    text: "version 1\naudio {\n  filter \"a\" gain=2\n}\n".into(),
    revealed: false,
  };
  candidate.apply_raw(edit).expect("raw edit");
  assert_eq!(
    candidate.read_raw(&main, true).expect("raw"),
    "version 1\naudio {\n  filter \"a\" gain=2\n}\n"
  );
}

#[test]
fn raw_edits_share_validation_and_report_a_semantic_diff() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(directory.path(), "main.kdl", "version 1\nwebui port=8080\n");
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let before = candidate.composition().semantic_hash();
  let edit = RawEdit {
    file: main.clone(),
    text: "version 1\nwebui port=9090\n".into(),
    revealed: false,
  };
  let diff = candidate.apply_raw(edit).expect("raw edit");
  assert!(diff.changed);
  assert!(
    diff
      .changes
      .iter()
      .any(|change| change.kind == ChangeKind::Changed)
  );
  assert_ne!(candidate.composition().semantic_hash(), before);

  // The same validation applies as for structured edits.
  let edit = RawEdit {
    file: main.clone(),
    text: "version 1\nwebui port=\"nope\"\n".into(),
    revealed: false,
  };
  let error = candidate.apply_raw(edit).expect_err("type error");
  match error {
    ConfigError::Validation(diagnostics) => {
      assert_eq!(diagnostics[0].code, "type");
    }
    other => panic!("unexpected error: {other:?}"),
  }
  assert_eq!(
    candidate.read_raw(&main, true).expect("raw"),
    "version 1\nwebui port=9090\n"
  );
}

#[test]
fn raw_parse_errors_become_diagnostics_without_source_text() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(
    directory.path(),
    "main.kdl",
    "version 1\nwebui token=s3cr3t\n",
  );
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let edit = RawEdit {
    file: main.clone(),
    text: "version 1\nwebui token=\"s3cr3t\n".into(),
    revealed: false,
  };
  let error = candidate.apply_raw(edit).expect_err("parse error");
  let rendered = format!("{error:?} {error}");
  assert!(!rendered.contains("s3cr3t"), "{rendered}");
  match error {
    ConfigError::Validation(diagnostics) => {
      assert_eq!(diagnostics[0].code, "parse");
      assert!(diagnostics[0].message.contains("does not parse"));
      assert!(diagnostics[0].span.is_some());
      assert!(diagnostics[0].file.is_some());
    }
    other => panic!("unexpected error: {other:?}"),
  }
}

#[test]
fn read_raw_on_a_file_that_does_not_parse_reports_an_error() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(
    directory.path(),
    "main.kdl",
    "version 1\nwebui token=s3cr3t\n",
  );
  write(directory.path(), "broken.kdl", "node {\n");
  write(
    directory.path(),
    "main2.kdl",
    "version 1\ninclude \"broken.kdl\"\n",
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  assert_eq!(
    candidate.read_raw(&main, false).expect("raw"),
    "version 1\nwebui token=\"<fibrae:secret>\"\n"
  );
  let candidate = compose_candidate(directory.path(), &["main2.kdl"]);
  let error = candidate
    .read_raw(&directory.path().join("broken.kdl"), false)
    .expect_err("broken file");
  assert_eq!(error.code(), "parse");
  assert!(!format!("{error:?}").contains("node {"));
  let error = candidate
    .read_raw(&directory.path().join("missing.kdl"), false)
    .expect_err("missing file");
  assert_eq!(error.code(), "not_found");
}

#[test]
fn structured_save_corrects_mismatched_and_missing_markers() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(
    directory.path(),
    "main.kdl",
    "version 1\naudio {\n  // namespace: wrong\n  filter \"a\" gain=1\n}\n",
  );
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let edit = structured(
    &main,
    existing_instance("audio.filter", "a"),
    EditChange::SetField {
      field: "gain".into(),
      value: Value::Integer(2),
      placement: None,
    },
  );
  candidate.apply_structured(edit).expect("edit");
  let text = candidate.read_raw(&main, true).expect("raw");
  assert_eq!(
    text,
    "version 1\naudio {\n  // namespace: audio\n  filter \"a\" gain=2\n}\n"
  );

  // A block with no marker gets one inserted before its first content.
  let main = write(
    directory.path(),
    "main.kdl",
    "version 1\naudio {\n  filter \"a\" gain=1\n}\n",
  );
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let edit = structured(
    &main,
    existing_instance("audio.filter", "a"),
    EditChange::SetField {
      field: "gain".into(),
      value: Value::Integer(3),
      placement: None,
    },
  );
  candidate.apply_structured(edit).expect("edit");
  let text = candidate.read_raw(&main, true).expect("raw");
  assert_eq!(
    text,
    "version 1\naudio {\n  // namespace: audio\n  filter \"a\" gain=3\n}\n"
  );
}

#[test]
fn structured_save_keeps_other_comments_and_inserts_marker_before_them() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(
    directory.path(),
    "main.kdl",
    "version 1\naudio {\n  // keep this\n  filter \"a\" gain=1\n}\n",
  );
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let edit = structured(
    &main,
    existing_instance("audio.filter", "a"),
    EditChange::SetField {
      field: "gain".into(),
      value: Value::Integer(4),
      placement: None,
    },
  );
  candidate.apply_structured(edit).expect("edit");
  let text = candidate.read_raw(&main, true).expect("raw");
  assert!(text.contains("// keep this"), "{text}");
  assert!(text.contains("// namespace: audio"), "{text}");
  assert!(
    text.find("// namespace: audio").expect("marker") < text.find("// keep this").expect("comment"),
    "{text}"
  );
}

#[test]
fn markers_are_excluded_from_the_semantic_hash() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "a.kdl",
    "version 1\naudio {\n  filter \"x\" gain=1\n}\n",
  );
  write(
    directory.path(),
    "b.kdl",
    "version 1\naudio {\n  // namespace: audio\n  filter \"x\" gain=1\n}\n",
  );
  let first = compose_candidate(directory.path(), &["a.kdl"]);
  let second = compose_candidate(directory.path(), &["b.kdl"]);
  assert_eq!(
    first.composition().semantic_hash(),
    second.composition().semantic_hash()
  );
  assert_ne!(
    first.composition().source_set_hash(),
    second.composition().source_set_hash()
  );
}

#[test]
fn structured_create_in_an_included_file_uses_the_include_namespace() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\naudio {\n  include \"parts.kdl\"\n}\n",
  );
  let parts = write(directory.path(), "parts.kdl", "");
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let edit = structured(
    &parts,
    new_target("audio.core", None),
    EditChange::Create {
      fields: vec![FieldAssignment {
        name: "workers".into(),
        value: Value::Integer(3),
      }],
    },
  );
  candidate.apply_structured(edit).expect("create");
  let text = candidate.read_raw(&parts, true).expect("raw");
  assert_eq!(text, "core workers=3\n");
  assert!(
    candidate
      .composition()
      .declaration_chains()
      .iter()
      .any(|chain| chain.plugin_id.as_str() == "audio.core"),
    "{:?}",
    candidate.composition().declaration_chains()
  );
}

#[test]
fn structured_create_rejects_a_plugin_outside_the_include_namespace() {
  let directory = TempDir::new().expect("temp dir");
  write(
    directory.path(),
    "main.kdl",
    "version 1\naudio {\n  include \"parts.kdl\"\n}\n",
  );
  let parts = write(directory.path(), "parts.kdl", "");
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let edit = structured(
    &parts,
    new_target("webui", None),
    EditChange::Create { fields: Vec::new() },
  );
  let error = candidate
    .apply_structured(edit)
    .expect_err("outside namespace");
  assert_eq!(error.code(), "invalid_edit", "{error:?}");
  assert_eq!(candidate.read_raw(&parts, true).expect("raw"), "");
}

#[test]
fn structured_create_encodes_mapping_and_sequence_fields() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(directory.path(), "main.kdl", "version 1\n");
  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let mut tls = fibrae_config::Mapping::new();
  tls.insert("cert", Value::String("cert.pem".into()));
  tls.insert("key", Value::String("key.pem".into()));
  let edit = structured(
    &main,
    new_target("audio.filter", Some("main")),
    EditChange::Create {
      fields: vec![
        FieldAssignment {
          name: "gain".into(),
          value: Value::Integer(2),
        },
        FieldAssignment {
          name: "tags".into(),
          value: Value::Sequence(vec![Value::String("a".into()), Value::String("b".into())]),
        },
        FieldAssignment {
          name: "tls".into(),
          value: Value::Mapping(tls),
        },
      ],
    },
  );
  candidate.apply_structured(edit).expect("create");
  let text = candidate.read_raw(&main, true).expect("raw");
  assert!(text.contains("filter main gain=2 {"), "{text}");
  assert!(text.contains("tags {"), "{text}");
  assert!(text.contains("item a"), "{text}");
  assert!(text.contains("tls cert=cert.pem key=key.pem"), "{text}");
  assert!(
    candidate.composition().diagnostics().is_empty(),
    "{:?}",
    candidate.composition().diagnostics()
  );
}

#[test]
fn nested_mapping_secrets_are_masked_and_preserved() {
  let directory = TempDir::new().expect("temp dir");
  let main = write(
    directory.path(),
    "main.kdl",
    "version 1\naudio {\n  filter \"a\" {\n    tls {\n      cert cert.pem\n      key secret-key\n    }\n  }\n}\n",
  );
  let candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let masked = candidate.read_raw(&main, false).expect("masked");
  assert!(masked.contains("key \"<fibrae:secret>\""), "{masked}");
  assert!(masked.contains("cert cert.pem"), "{masked}");
  assert!(!masked.contains("secret-key"), "{masked}");

  let mut candidate = compose_candidate(directory.path(), &["main.kdl"]);
  let edit = RawEdit {
    file: main.clone(),
    text: masked.replace("cert cert.pem", "cert other.pem"),
    revealed: false,
  };
  candidate.apply_raw(edit).expect("raw edit");
  let text = candidate.read_raw(&main, true).expect("raw");
  assert!(text.contains("cert other.pem"), "{text}");
  assert!(text.contains("key secret-key"), "{text}");
}
