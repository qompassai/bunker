# Skills - `.agents/skills/`

`.agents/skills/` is the cross-tool Agent Skills discovery path:
any agent that follows the standard looks here for the skills
scoped to this repo.

- **Repo-scoped skills live here**, one directory per skill:
  `.agents/skills/<skill-name>/SKILL.md`, with any supporting
  files under the same directory.
- **Estate-wide skills do NOT live here.** They stay central, in
  the estate's custom-skills tree, and are censused by gunsmith
  (qompassai) / bespoke (NTRanch). Do not copy a central skill
  into a repo, and do not promote a repo skill to central without
  a census entry.
- **The slot ships empty by design.** The discovery path exists
  from birth, so the first repo-scoped skill lands where every
  tool already looks - no retrofit, no second home.
