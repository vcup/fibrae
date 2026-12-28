//! Semantic diff between two compositions.

use std::collections::{BTreeMap, BTreeSet};

use crate::composition::{Composition, EffectiveConfiguration};
use crate::plugin::PluginId;
use crate::{ConfigPath, Mapping, Value};

/// The kind of semantic change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum ChangeKind {
  /// A plugin, instance, array item, field, or opaque node was added.
  Added,
  /// A plugin, instance, array item, field, or opaque node was removed.
  Removed,
  /// A value changed.
  Changed,
}

/// One semantic change.
///
/// A change carries only identity and location, never values or secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SemanticChange {
  /// Change kind.
  pub kind: ChangeKind,
  /// Plugin ID, when the change belongs to a registered plugin.
  #[cfg_attr(feature = "serde", serde(default))]
  pub plugin_id: Option<PluginId>,
  /// Dictionary instance ID, when the change belongs to one instance.
  #[cfg_attr(feature = "serde", serde(default))]
  pub instance: Option<String>,
  /// Array item position, when the change belongs to one array item.
  #[cfg_attr(feature = "serde", serde(default))]
  pub array_index: Option<usize>,
  /// Path of the changed field relative to the plugin, instance, or item;
  /// the opaque node path for an opaque declaration; empty for a whole
  /// plugin, instance, or item.
  pub path: ConfigPath,
}

/// Semantic differences between two compositions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SemanticDiff {
  /// Whether there is at least one change.
  pub changed: bool,
  /// Changes in deterministic order.
  pub changes: Vec<SemanticChange>,
}

impl SemanticDiff {
  /// An empty diff.
  pub fn unchanged() -> Self {
    Self::default()
  }

  /// Build a diff from changes.
  pub fn from_changes(changes: Vec<SemanticChange>) -> Self {
    Self {
      changed: !changes.is_empty(),
      changes,
    }
  }
}

struct Context {
  plugin_id: Option<PluginId>,
  instance: Option<String>,
  array_index: Option<usize>,
}

pub(crate) fn semantic_diff(before: &Composition, after: &Composition) -> SemanticDiff {
  let mut changes = Vec::new();
  let plugin_ids: BTreeSet<PluginId> = before
    .plugin_ids()
    .into_iter()
    .chain(after.plugin_ids())
    .collect();
  for plugin_id in plugin_ids {
    let left = before.raw_effective(&plugin_id);
    let right = after.raw_effective(&plugin_id);
    let context = Context {
      plugin_id: Some(plugin_id.clone()),
      instance: None,
      array_index: None,
    };
    match (left, right) {
      (None, Some(_)) => changes.push(change(ChangeKind::Added, &context, ConfigPath::empty())),
      (Some(_), None) => changes.push(change(ChangeKind::Removed, &context, ConfigPath::empty())),
      (Some(left), Some(right)) => diff_configuration(&left, &right, &context, &mut changes),
      (None, None) => {}
    }
  }

  let left_opaque: BTreeMap<Vec<String>, &Value> = before
    .opaque_declarations()
    .iter()
    .map(|declaration| (declaration.path.clone(), &declaration.value))
    .collect();
  let right_opaque: BTreeMap<Vec<String>, &Value> = after
    .opaque_declarations()
    .iter()
    .map(|declaration| (declaration.path.clone(), &declaration.value))
    .collect();
  let paths: BTreeSet<&Vec<String>> = left_opaque.keys().chain(right_opaque.keys()).collect();
  for path in paths {
    let context = Context {
      plugin_id: None,
      instance: None,
      array_index: None,
    };
    let config_path = ConfigPath::keys(path.iter().map(String::as_str));
    match (left_opaque.get(path), right_opaque.get(path)) {
      (None, Some(_)) => changes.push(change(ChangeKind::Added, &context, config_path)),
      (Some(_), None) => changes.push(change(ChangeKind::Removed, &context, config_path)),
      (Some(left), Some(right)) => {
        if left != right {
          changes.push(change(ChangeKind::Changed, &context, config_path));
        }
      }
      (None, None) => {}
    }
  }

  SemanticDiff::from_changes(changes)
}

fn change(kind: ChangeKind, context: &Context, path: ConfigPath) -> SemanticChange {
  SemanticChange {
    kind,
    plugin_id: context.plugin_id.clone(),
    instance: context.instance.clone(),
    array_index: context.array_index,
    path,
  }
}

fn diff_configuration(
  before: &EffectiveConfiguration,
  after: &EffectiveConfiguration,
  context: &Context,
  changes: &mut Vec<SemanticChange>,
) {
  match (before, after) {
    (EffectiveConfiguration::Singleton(left), EffectiveConfiguration::Singleton(right)) => {
      diff_value(left, right, &ConfigPath::empty(), context, changes);
    }
    (EffectiveConfiguration::Dictionary(left), EffectiveConfiguration::Dictionary(right)) => {
      let left: BTreeMap<&str, &Value> = left
        .iter()
        .map(|item| (item.instance.as_str(), &item.value))
        .collect();
      let right: BTreeMap<&str, &Value> = right
        .iter()
        .map(|item| (item.instance.as_str(), &item.value))
        .collect();
      let instances: BTreeSet<&str> = left.keys().chain(right.keys()).copied().collect();
      for instance in instances {
        let instance_context = Context {
          plugin_id: context.plugin_id.clone(),
          instance: Some(instance.to_owned()),
          array_index: None,
        };
        match (left.get(instance), right.get(instance)) {
          (None, Some(_)) => {
            changes.push(change(
              ChangeKind::Added,
              &instance_context,
              ConfigPath::empty(),
            ));
          }
          (Some(_), None) => {
            changes.push(change(
              ChangeKind::Removed,
              &instance_context,
              ConfigPath::empty(),
            ));
          }
          (Some(left), Some(right)) => {
            diff_value(
              left,
              right,
              &ConfigPath::empty(),
              &instance_context,
              changes,
            );
          }
          (None, None) => {}
        }
      }
    }
    (EffectiveConfiguration::Array(left), EffectiveConfiguration::Array(right)) => {
      let common = left.len().min(right.len());
      for index in 0..common {
        let item_context = Context {
          plugin_id: context.plugin_id.clone(),
          instance: None,
          array_index: Some(index),
        };
        diff_value(
          &left[index],
          &right[index],
          &ConfigPath::empty(),
          &item_context,
          changes,
        );
      }
      for index in common..right.len() {
        let item_context = Context {
          plugin_id: context.plugin_id.clone(),
          instance: None,
          array_index: Some(index),
        };
        changes.push(change(
          ChangeKind::Added,
          &item_context,
          ConfigPath::empty(),
        ));
      }
      for index in common..left.len() {
        let item_context = Context {
          plugin_id: context.plugin_id.clone(),
          instance: None,
          array_index: Some(index),
        };
        changes.push(change(
          ChangeKind::Removed,
          &item_context,
          ConfigPath::empty(),
        ));
      }
    }
    _ => changes.push(change(ChangeKind::Changed, context, ConfigPath::empty())),
  }
}

fn diff_value(
  before: &Value,
  after: &Value,
  path: &ConfigPath,
  context: &Context,
  changes: &mut Vec<SemanticChange>,
) {
  match (before, after) {
    (Value::Mapping(left), Value::Mapping(right)) => {
      diff_mapping(left, right, path, context, changes);
    }
    (Value::Sequence(left), Value::Sequence(right)) => {
      let common = left.len().min(right.len());
      for index in 0..common {
        diff_value(
          &left[index],
          &right[index],
          &path.clone().then_index(index),
          context,
          changes,
        );
      }
      for index in common..right.len() {
        changes.push(change(
          ChangeKind::Added,
          context,
          path.clone().then_index(index),
        ));
      }
      for index in common..left.len() {
        changes.push(change(
          ChangeKind::Removed,
          context,
          path.clone().then_index(index),
        ));
      }
    }
    _ => {
      if before != after {
        changes.push(change(ChangeKind::Changed, context, path.clone()));
      }
    }
  }
}

fn diff_mapping(
  before: &Mapping,
  after: &Mapping,
  path: &ConfigPath,
  context: &Context,
  changes: &mut Vec<SemanticChange>,
) {
  let keys: BTreeSet<&str> = before
    .iter()
    .map(|(key, _)| key)
    .chain(after.iter().map(|(key, _)| key))
    .collect();
  for key in keys {
    let key_path = path.clone().then_key(key);
    match (before.get(key), after.get(key)) {
      (None, Some(_)) => changes.push(change(ChangeKind::Added, context, key_path)),
      (Some(_), None) => changes.push(change(ChangeKind::Removed, context, key_path)),
      (Some(left), Some(right)) => diff_value(left, right, &key_path, context, changes),
      (None, None) => {}
    }
  }
}
