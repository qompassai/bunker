# AGENTS.md — bunker

## What this repo is

Bunker: a self-hosted Nix binary cache with hybrid post-quantum
signing (that is the description in `flake.nix`). It is a Rust
workspace plus Nix packaging and a NixOS surface.

## Layout

- `Cargo.toml` / `Cargo.lock` — Rust workspace (resolver 2) with
  members `common`, `server`, `client`, and `proxy`.
- `common/`, `server/`, `client/`, `proxy/` — the workspace members.
- `flake.nix` / `flake.lock` — Nix flake built on flake-parts, crane,
  and fenix, with nixpkgs and nixpkgs-stable (nixos-25.11) inputs.
- `nixos/` — the NixOS surface.
- `docs/` — documentation; currently `docs/consumer-profiles.md`.
- `LICENSE` and `license/` — licensing material; check them before
  redistributing anything.

## Build and test

- The Rust workspace is defined by the root `Cargo.toml`, so the
  entry points are the usual Cargo ones for a workspace: build and
  test from the repo root with `cargo build` and `cargo test`.
- The flake provides the Nix route: `nix develop` for the dev
  environment and the flake's own checks where defined.
- Release profile (root `Cargo.toml`): opt-level 3, debug 1, LTO on.

## Conventions

- Keep changes inside the workspace member that owns the behaviour;
  shared code belongs in `common`.
- Do not invent commands, routes, or configuration the tree does
  not show; read the member's own sources before describing it.

## Agent notes

- Project memory, where present, lives under `.agents/memory/`;
  check there before assuming current status.
- Repo skills, where present, live in the standard skills slots
  (`.claude/skills/` for Claude Code); none were in evidence at
  authoring time, so do not assume one exists.
