//! Plugin ID grammar and ordering behavior.

#![expect(clippy::expect_used, reason = "tests assert on parsed plugin IDs")]

use std::str::FromStr;

use fibrae_config::{NodeKind, PluginDependency, PluginId, PluginIdError, UpdateMode};

#[test]
fn plugin_ids_parse_dot_separated_segments() {
  let id = PluginId::parse("audio.filter.noise-gate_1").expect("valid plugin ID");
  assert_eq!(id.to_string(), "audio.filter.noise-gate_1");
  assert_eq!(id.as_str(), "audio.filter.noise-gate_1");
  assert_eq!(
    id.segments().collect::<Vec<_>>(),
    ["audio", "filter", "noise-gate_1"]
  );
  assert_eq!(id.node_name(), "noise-gate_1");
  assert_eq!(
    id.namespace_segments().collect::<Vec<_>>(),
    ["audio", "filter"]
  );

  let single = PluginId::from_str("webui").expect("single segment");
  assert_eq!(single.node_name(), "webui");
  assert_eq!(single.namespace_segments().count(), 0);
  assert_eq!(single.segments().collect::<Vec<_>>(), ["webui"]);
}

#[test]
fn plugin_ids_reject_invalid_segments() {
  for invalid in [
    "",
    "Audio.filter",
    "audio.Filter",
    "1audio",
    "-audio",
    "_audio",
    "audio.",
    ".audio",
    "audio..filter",
    "audio.fil ter",
    "audio/filter",
    "audio:filter",
    "audio.filt@r",
    "audio.fi\u{e9}lter",
  ] {
    assert!(
      PluginId::parse(invalid).is_err(),
      "{invalid:?} must be rejected"
    );
  }
  assert!(matches!(PluginId::parse(""), Err(PluginIdError::Empty)));
  assert!(matches!(
    PluginId::parse("audio."),
    Err(PluginIdError::EmptySegment)
  ));
  assert!(matches!(
    PluginId::parse("Audio"),
    Err(PluginIdError::InvalidSegment(_))
  ));
}

#[test]
fn version_and_include_are_reserved_segments() {
  for reserved in ["version", "include", "audio.version", "audio.include"] {
    assert!(
      matches!(
        PluginId::parse(reserved),
        Err(PluginIdError::ReservedSegment(_))
      ),
      "{reserved:?} must be reserved"
    );
  }
  // The words are reserved only as whole segments.
  assert!(PluginId::parse("versions").is_ok());
  assert!(PluginId::parse("audio.include_x").is_ok());
  assert!(PluginId::parse("version-control").is_ok());
}

#[test]
fn plugin_ids_order_by_their_text() {
  let mut ids = [
    PluginId::parse("b").expect("valid"),
    PluginId::parse("a.z").expect("valid"),
    PluginId::parse("a.b").expect("valid"),
  ];
  ids.sort();
  assert_eq!(
    ids.iter().map(ToString::to_string).collect::<Vec<_>>(),
    ["a.b", "a.z", "b"]
  );
}

#[test]
fn plugin_ids_can_be_built_from_path_segments() {
  let id =
    PluginId::from_segments(&["audio".to_owned(), "filter".to_owned()]).expect("valid segments");
  assert_eq!(id.to_string(), "audio.filter");
  assert!(PluginId::from_segments(&Vec::<String>::new()).is_err());
  // A segment that contains a dot is not a valid segment; a node name with a
  // dot is one opaque segment and never a plugin ID.
  assert!(PluginId::from_segments(&["audio.filter".to_owned()]).is_err());
}

#[test]
fn node_kinds_and_update_modes_have_stable_defaults() {
  assert_eq!(UpdateMode::default(), UpdateMode::Reload);
  assert_ne!(UpdateMode::InPlace, UpdateMode::Reload);
  assert_ne!(NodeKind::Singleton, NodeKind::Dictionary);
  assert_ne!(NodeKind::Dictionary, NodeKind::Array);
  let dependency = PluginDependency {
    id: PluginId::parse("audio.core").expect("valid"),
    requirement: "^1".into(),
  };
  assert_eq!(dependency.id.to_string(), "audio.core");
  assert_eq!(dependency.requirement, "^1");
}
