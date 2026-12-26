# Agent guidance

Read [GLOSSARY.md](GLOSSARY.md), the ADRs under [docs/adr](docs/adr/), and the
crate README before changing an area.

- Work on `master`. Do not use `main`.
- Use two-space indentation for all authored Rust, docs, examples, and new
  fixtures. The only exception is preservation-test input that deliberately
  contains a user's existing whitespace; it must be labeled test data and is
  excluded from the tab check.
- Preserve comments unless the behavior they describe is intentionally
  removed.
- Never add a format crate, UI library, network client, or Git client to a
  core crate. Boundary tests enforce this.
- Test-first for behavior changes; keep edits transactional and verified.
- ADR bodies are immutable. Supersede or add a dated addendum instead of
  rewriting accepted decisions.
- Do not commit machine-local dependency patches.

## Agent skills

### Issue tracker

Issues live in GitHub Issues for `vcup/fibrae`. See `docs/agents/issue-tracker.md`.

### Triage labels

The five canonical triage labels are `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, and `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: domain vocabulary is in `GLOSSARY.md` at the repo root, and decisions are in `docs/adr/`. See `docs/agents/domain.md`.
