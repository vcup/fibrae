# fibrae-yaml

Lossless YAML 1.2.2 configuration documents, multi-document streams, and file
stores built on `oneyaml` 1.4. The YAML 1.2.2 Core schema is the default and
YAML 1.1 behaviours are off: `yes`/`no`/`on`/`off` stay strings, merge keys
(`<<`) are not merged, and a `%YAML 1.1` directive does not switch the
reader to YAML 1.1.

Unedited documents render byte-identically, including comments, blank lines,
CRLF or LF line endings, a trailing newline or its absence, quoted and block
scalars, escape lines, flow collections, anchors and aliases, tags,
directives, and document separators. Generic edits use oneyaml `Path`
objects, so keys containing dots or brackets are addressed exactly; comments,
blank lines, anchors, tags, directives, and untouched formatting are
preserved. All edits in one `apply` call are transactional: a failed edit
leaves the document byte-identical.

The generic projection is the portable structural subset: aliases and
anchored nodes stay readable, while explicit tags, merge keys (`<<`), and
non-string mapping keys are preserved for the native API and report
`Unsupported` rather than being flattened. Malformed input returns a typed
`ConfigError::Parse` error and no document. Multi-document input is read and
edited through `YamlStream`; `YamlConfigDocument` accepts one document.

`YamlConfigStore` and `YamlStreamStore` write atomically: a process-unique
temporary file is written, fsynced, and renamed over the target, so
concurrent saves never expose a partial file and the last completed save
wins. The crate depends only on `fibrae-config` and `oneyaml`. It is not
extended for namespaces, includes, or plugin instances; composed
configuration is provided by the KDL adapter.
