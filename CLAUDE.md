# Repo conventions

## Git commits

Do **not** add a `Co-Authored-By: Claude ...` trailer (or any AI-attribution
trailer) to commit messages in this repository. Write commit messages as
if authored directly by the committing user, with no mention of Claude,
Anthropic, or AI assistance anywhere in the message.

Do **not** reference milestone labels (e.g. "M1", "M6") in commit messages
either. Describe what the commit actually does (e.g. "add the tool gate")
rather than which internal milestone it corresponds to.

## Architecture documentation

Every architecture-level decision or design — not routine code changes, but
things like an invariant the whole system depends on, a chosen data model,
a merge/precedence rule, a security property, a tradeoff between two viable
designs — must be documented under `docs/decisions/` as it's made, not
after the fact. One file per milestone/feature area, numbered sequentially
(`docs/decisions/000N-short-name.md`), covering: what was decided, why, and
any invariant or gotcha a future change must not violate. See
`docs/README.md` for the index. Keep entries concise — decisions and
rationale, not a restatement of the code.
