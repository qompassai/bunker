# Changesets

This folder follows the `@changesets/cli` convention — a tool that helps
multi-package repos release. To learn more about how changesets work, see
the docs at https://github.com/changesets/changesets.

In this fleet the folder is the repo's change-intent ledger: every change
that alters behaviour, an API, or shipped artefacts adds one small markdown
file here declaring the packages it touches, the bump each deserves, and a
user-facing message that becomes the CHANGELOG entry. How the ledger is
consumed at release time — the real `@changesets/cli` flow in JS/TS repos,
the fleet's own release discipline in Rust repos — is specified by the
estate's `local-changesets` skill.
