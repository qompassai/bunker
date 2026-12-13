# CLAUDE.md — bunker-followons

Read `AGENTS.md` first: it is the primary instruction file for this
repo. Do not assume another instruction file was auto-loaded. If
anything here conflicts with `AGENTS.md`, surface the conflict
instead of silently weakening the repo rules in `AGENTS.md`.

## Claude Code notes

- This tree is a Bunker tree: a post-quantum secure Nix binary
  cache server (a fork of zhaofengli/attic, per `.ai/memory/`),
  with a Rust workspace whose members are `bunker`, `client`,
  `server`, `token`, and `proxy`, plus a `justfile` and a Nix flake.
- Skills discovery: `.claude/skills/` is the Claude Code skills
  slot; no skills directory was in evidence at authoring time, so
  check for one before relying on it.
- Memory: current-work notes live at `.ai/memory/current.md`.
  It records the PQ hardening program, hybrid signatures
  (Ed25519 + ML-DSA-65) for NAR signing, and the NixOS deployment
  target — read it before assuming status.
- Preferred verification: the gates named in `.ai/memory/` are
  cargo build, clippy with `-D warnings`, and tests split 50/50
  validation/adversarial. The `justfile` also carries CI targets
  such as `ci-unit-tests` and `ci-rustfmt`.
