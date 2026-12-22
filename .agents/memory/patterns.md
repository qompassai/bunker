# Patterns

Conventions, recipes, gotchas for this repo.

- **Regenerate the SCIP index** after any structural change:
  `./scripts/scip-index.sh` (or `nix run .#scip`). The index is a
  generated file (`.scip/index.scip`, gitignored); bloch reads it
  from there.
- **Registry surfaces move with the tools:** any change that adds,
  removes, or renames a tool updates `server.json` and
  `.well-known/agent-card.json` in the same commit.
- **The dashboard is an enhancement, never the only path:**
  `dashboard_data` returns byte-identical text with or without the
  Apps extension negotiated. The two-session proof in
  `tests/apps.rs` is the gate; do not weaken it.
