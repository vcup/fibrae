# fibrae-yaml

Lossless YAML 1.2 configuration documents, multi-document streams, and file
stores built on `oneyaml`. Unedited documents render byte-identically.
Generic edits use oneyaml `Path` objects, so keys containing dots or
brackets are addressed exactly; comments, blank lines, anchors, and untouched
formatting are preserved. The generic projection is the portable structural
subset: aliases and anchored nodes stay readable, while explicit tags, merge
keys (`<<`), and non-string mapping keys are preserved for the native API and
report `Unsupported` rather than being flattened. The crate depends only on
`fibrae-config` and `oneyaml`.
