# Agent configuration for bunker-signing-tranche

<!-- Licence: see the repository LICENSE file. -->

Skills live in `.claude/skills/` (Claude Code) and `.agents/skills/`
(cross-tool path read by OpenCode, Codex, Cursor, Copilot, Gemini
CLI). OpenCode also reads `.claude/skills/` directly.

This repo carries no `.claude/settings.json`: repo `.claude/` holds
the README and the skills slot only; machine settings stay in the
operator's home configuration.

This slot is `.agents/skills/`; its sibling slot is `.claude/skills/`.
