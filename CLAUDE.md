# CLAUDE.md — bunker

Read `AGENTS.md` first: it is the primary instruction file for this
repo. Do not assume another instruction file was auto-loaded. If
anything here conflicts with `AGENTS.md`, surface the conflict
instead of silently weakening the repo rules in `AGENTS.md`.

## Claude Code notes

- Skills discovery: `.claude/skills/` is the Claude Code skills
  slot. No skills directory was in evidence at authoring time, so
  check for one before relying on it.
- Memory: project memory, where present, lives under
  `.agents/memory/`; there is also consumer documentation at
  `docs/consumer-profiles.md`.
- Verification route: the evidence names no repo-specific verifier
  beyond the Cargo workspace and the Nix flake described in
  `AGENTS.md`; use those, and report exactly what ran.
