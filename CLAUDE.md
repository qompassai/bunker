# CLAUDE.md — bunker-signing-tranche

Start with `AGENTS.md`: that is this repo's primary instruction
file. Do not assume another instruction file was auto-loaded.
Where this file and `AGENTS.md` disagree, raise the conflict
rather than quietly softening the rules in `AGENTS.md`.

## Claude Code notes

- Repo shape, from its own tree: the Secure Nix Cache Server —
  a Rust workspace (members `bunker`, `client`, `server`,
  `token`, `proxy`), a Nix flake, a `justfile`, `integration-tests/`,
  and NixOS material under `nixos/`.
- Skills discovery sits at `.claude/skills/`; none was listed in
  this repo's evidence, so verify its presence before using it.
- Memory lives in `.ai/memory/` — `current.md` describes a
  post-quantum hardening program for this attic fork, hybrid
  Ed25519 + ML-DSA-65 NAR signing, and Tiger Style Rust as a
  standing rule for new and changed code.
- Verification named in that memory: `cargo build`, clippy with
  warnings denied, and tests split evenly between validation and
  adversarial cases. The `justfile` exposes CI entry points
  including `ci-unit-tests`, `ci-rustfmt`, and `ci-build-wasm`.
