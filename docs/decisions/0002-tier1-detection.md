# 0002 — Tier-1 deterministic detection

## Context

The first real enforcement signal: regex + checksums + a handful of
heuristics, with no model involved. Everything here is designed around one
rule — a detector should never be more confident than the evidence
supports, and a false positive here costs trust in the whole gateway.

## Decisions

- **Normalize first, always.** NFKC + an explicit Cyrillic/Greek confusable
  map + zero-width-character stripping, before any pattern runs. If
  normalization changes a span that then matches, that's itself a signal
  (`HOMOGLYPH_OBFUSCATION`) — an obfuscation attempt is worth reporting, not
  silently defeating.
- **Injection risk is flat (0.9), not graded.** A literal pattern either hit
  or it didn't; inventing a fractional confidence would be false precision.
  Two precision fixes are load-bearing and covered by tests: bare `act as`
  must not fire on "act as a helpful assistant" (needs a jailbreak-persona
  lookahead), and bare `configuration` must not fire on "the configuration
  options" (only `your config`/`hidden config` counts).
- **Checksum confirms, cue rescues.** A bare digit run must pass its
  checksum (Luhn/Verhoeff/IBAN/ABA/NPI/GSTIN) to be accepted; a value a
  human explicitly labelled ("card number:") survives a typo'd check digit.
  A **rejected span is still claimed** so a shorter pattern can't grab a
  fragment of it — e.g. a 16-digit non-Luhn number must not let a 12-digit
  Aadhaar pattern match the middle of it.
- **The heuristic keyword classifier matches whole tokens, not substrings.**
  Found and fixed during M4, but the principle belongs here: naive substring
  containment made a tool named `frobnicate_widget` misclassify as `read`
  because `widget` contains `get`. Tokenize on non-alphanumeric boundaries
  and require an exact token match.
- **One detection path per signal.** Never keep a second, looser copy of a
  detector "just in case" — the reference design's own history shows this
  is exactly how a fixed false positive quietly comes back.
- **Report unavailability, not silence.** `tier1_ran`/`tier2_ran`/`tier3_ran`
  booleans (later tiers, M9) exist so "the tier found nothing" is never
  confused with "the tier never ran."
- **The policy-visible `detections` dict only carries keys with signal.**
  This is what makes an `exists` condition in a rule mean something —
  absence of a key, not a falsy value, is how "nothing here" is expressed.

## Consequence for future milestones

Tier 2/3 (M9) must fuse into the same `detections` dict via `max`, never
override or replace a Tier-1 finding — risk only ever rises through the
cascade.
