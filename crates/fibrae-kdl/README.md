# fibrae-kdl

Lossless KDL v2 configuration documents built on the `kdl` crate (strict
`parse_v2`, span feature, no v1 fallback). Unedited documents render
byte-identically, including comments, block comments, blank lines, line
endings, a trailing newline or its absence, quoted identifiers, and escape
lines. Generic edits preserve untouched formatting. The crate depends only on
`fibrae-config` and `kdl`.

- `KdlConfigDocument` parses, reads, edits transactionally, renders, and
  reports origins. `KdlConfigStore` is the file-backed `ConfigStore`.
- `KdlAddress` is a typed address that keeps KDL's two namespaces apart:
  named nodes (and children) and properties. `read_address`,
  `origin_address`, `rename_address`, and `append_child_address` take it. A
  property and a child with the same name share one generic `ConfigPath`; the
  typed address names each explicitly.
- `rename` and `append_child` are KDL-specific helpers outside the generic
  edit contract because nodes are named. Generic `append` is unsupported.
- Edits apply to a clone, render, reparse, and compare semantic content
  before committing. A document whose source the AST cannot render
  byte-identically (for example a trailing comment after a child block, or
  `(type) node` spacing) still reads, but `render` returns the original bytes
  and edits are refused rather than reformatting user text.
- The generic projection is the structural subset: a node with one positional
  argument is a scalar, a node with properties or children is a mapping, and
  a node with neither is null. Other shapes report `Unsupported` instead of
  being flattened.
- Store saves write a process-unique temporary file, fsync it, and rename it
  over the target. A failed save removes the temporary file. Concurrent saves
  never expose a partial file.