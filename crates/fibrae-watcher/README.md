# fibrae-watcher

Optional OS file watcher and configuration session for fibrae.

The watcher observes configuration roots and the directories that can hold
included files, and reports debounced changes (creation, modification,
deletion, rename) without reading or parsing configuration. Each watched
directory is observed recursively, so a file added to a wildcard include
directory is reported without re-arming the watcher. Events that are not
under a watched path are ignored, and access events are not requested, so a
read of the configuration never looks like an edit.

A configuration session composes the configuration from its roots, remembers
the last applied composition, and applies a new one only when its semantic
hash changed. A failed recomposition or a failed apply leaves the old
configuration in place. Notifications are an input to the session, so a host
can drive it from the watcher or deterministically from a test.

The crate has no configuration-format, UI, network, or Git dependency, and no
other crate depends on an OS-notification crate.

## Build and test

```bash
cargo test -p fibrae-watcher --offline
```

See the crate documentation (`cargo doc -p fibrae-watcher --open`) and the ADRs under `docs/adr/` for design context.
