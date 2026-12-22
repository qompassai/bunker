# Roadmap — bunker (unclassified) — v0.1 → v1.0
<!-- bloch:roadmap schema=1 kind=unclassified lane=general baseline=0.1.0 target=1.0.0 -->

How to work this roadmap (any agent): run `bloch task start R-xxx --agent <you>` before working a task, `bloch task done R-xxx` when you believe it is complete — done runs every `verify:` command and flips the task green only if all pass; there is no override. `bloch task fail R-xxx --error "..."` records a failure. Fixes learned the hard way land in `.agents/memory/lessons.md` via the inbox/promote flow and are surfaced in every HANDOFF.

## What 1.0 means here

<Curate this: the bar for 1.0, in the owner's words. Until it is written, 1.0 means the Phase 1 baseline below is green and the repo does the one job its description promises.>

## Phase 1 — Baseline truth
- [ ] R-101 Tree state is clean and reviewable
  - verify: git status --porcelain
- [ ] R-102 bloch memory index regenerates
  - verify: bloch . --update-memory
