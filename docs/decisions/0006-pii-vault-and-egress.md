# 0006 — PII vault and the streaming egress verifier

## Context

Ingress had been detecting PII since the second milestone but never acting
on it — the raw message still went upstream unchanged. This is the
milestone where sanitization actually happens, plus the hardest part of
the whole detection design: a leak split across two SSE chunks is
invisible to a scanner that only looks at one chunk at a time.

## Decisions

- **The message forwarded upstream is the sanitized one, never the raw
  one.** Ingress now tokenizes/redacts/blocks per the policy's
  `pii.entities` before calling the upstream at all — closing a gap where
  detection ran but nothing was actually done about it.
- **An entity nobody configured is tokenized — except a credential-shaped
  one, which defaults to redact.** This is a fix made *during* this
  milestone, not a decision made in advance: a live end-to-end test showed
  an API key typed into a prompt getting tokenized on ingress, echoed back
  by the (mock) model as a vault token, missed by egress leak detection
  (a token doesn't look like a secret), and then faithfully *rehydrated*
  back to the real key before the response reached the client — silently
  round-tripping a leaked credential right back out. Tokenize-then-restore
  is correct for PII the model needs to reason about coherently (an SSN,
  an email); it is actively wrong for a secret, where the entire point is
  that it must not come back out at all. `CREDENTIAL_ENTITIES` in
  `vault.py` changes only the *unconfigured* default to `redact`; an
  explicit policy override is still honored.
- **Egress detection only ever catches genuinely new, unprotected PII.**
  Tier-1 runs on the text as the model actually produced it, which still
  contains any vault tokens minted on ingress — a token isn't shaped like
  the PII it replaced, so it can't false-positive as a fresh leak. This is
  what "any new PII the model produced is caught independently" means in
  practice, not a separate mechanism.
- **A TRANSFORM verdict forces redaction of every entity found**, not just
  the ones individually configured that way — a rule that fires transform
  is asking for the stricter outcome, so per-entity config is overridden
  for that response.
- **The streaming holdback verifier's scan window is `released_tail +
  buffer`, not just the newest delta.** The holdback (64 characters) must
  exceed the longest secret/PII-token shape, or a pattern split exactly
  across the holdback boundary could still slip through. A leak is caught
  and the stream is cut *before* any of the offending span is released —
  verified with a test that feeds a secret split across two arbitrary
  chunk boundaries and asserts zero leaked characters, not just that the
  final message says "withheld."
- **Emission only ever cuts on whitespace.** This is what guarantees a
  token or secret is never split across two separate released pieces
  (which would defeat scanning the *next* piece for it).
- **Monitor mode doesn't cut the stream, and doesn't tokenize/redact/
  rehydrate at ingress or egress either.** Consistent with "monitor blocks
  nothing": if nothing is being enforced, there's nothing to protect
  differently, and forwarding the raw stream is what "observe reality
  as-is" actually means for this stage.
- **Exactly one egress decision is recorded for a whole stream**, the same
  invariant as the non-streaming path — `_post` is called once, after the
  loop, with the accumulated buffer, not once per chunk.
- **The engine still yields plain strings; the proxy owns SSE.** `pipeline.
  stream_egress` takes an `AsyncIterator[str]` of upstream deltas and
  yields plain `str` pieces — no knowledge of `text/event-stream` framing
  leaks into the engine. The proxy wraps every non-streaming-egress
  outcome (an ingress denial, a tool call, a HITL result) as a **single-shot**
  SSE sequence too, so a client that asked for `stream: true` always gets
  back a valid stream regardless of which stage actually decided.

## Consequence for future milestones

Tier 2/3 (M9) plugging into the same fusion point (see 0002) must also
respect "risk only rises" inside the streaming `leak_in` check, not just
the non-streaming path — the two must not diverge in what counts as a leak.
