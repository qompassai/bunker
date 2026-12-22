# bunker

The Secure Nix Cache Server

## Agent state

- `.agents/` — content lane (`.agents/lane`), roadmap (`.agents/roadmap.md`), memory (`.agents/memory/`; start at `.agents/memory/INDEX.md`).
- bloch: the memory index regenerates with `bloch . --update-memory`; generated files (`bloch-last.json`, `bloch-summary.md`) are gitignored, never committed.

## Skills

Estate-wide skills stay central (gunsmith census; the org skills repo is the served set's source). `.agents/skills/` is the repo-scoped discovery slot and ships empty by design — see `.agents/skills/README.md`.
