"""Sequence matching over tool-call history (05-POLICY-ENGINE.md §7.2).

Stateless: each evaluation re-matches the ordered history, so there are no
cursors to corrupt and hot-swapping a policy mid-session is safe. The
canonical rule this exists for: reading customer data is fine, sending an
email is fine, doing both in that order is exfiltration.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from llmshield.engine.policy.compiler import CompiledSequence, CompiledSequenceStep
from llmshield.engine.types import Verdict, VerdictAction

_ACTION_STRENGTH = {"deny": 4, "hold": 3, "audit": 1}


@dataclass
class HistoryEntry:
    name: str
    class_: str
    tags: list[str] = field(default_factory=list)
    args: dict = field(default_factory=dict)
    seconds_ago: float | None = None  # None => untimestamped


def _step_matches(step: CompiledSequenceStep, entry: HistoryEntry) -> bool:
    if step.name is not None and step.name != entry.name:
        return False
    if step.class_ is not None and step.class_ != entry.class_:
        return False
    if step.tags and not set(step.tags).issubset(set(entry.tags)):
        return False
    if step.args_predicate is not None:
        ctx = {"tool": {"name": entry.name, "class": entry.class_, "tags": entry.tags, "args": entry.args}}
        if not step.args_predicate(ctx):
            return False
    return True


def _window(history: list[HistoryEntry], within: str | dict) -> list[HistoryEntry]:
    if within == "session" or not isinstance(within, dict):
        return history
    if "last_n_calls" in within:
        n = within["last_n_calls"]
        return history[-(n - 1):] if n > 1 else []
    if "seconds" in within:
        # Documented fallback: untimestamped history is treated as the whole
        # session (the validator warns when this is the case at compose time).
        if any(e.seconds_ago is None for e in history):
            return history
        limit = within["seconds"]
        return [e for e in history if e.seconds_ago is not None and e.seconds_ago <= limit]
    return history


def matches(seq: CompiledSequence, history: list[HistoryEntry], current: HistoryEntry) -> bool:
    """The LAST step must match `current`; earlier steps are an ordered,
    possibly gapped subsequence of the PRIOR history within the window."""
    if not seq.enabled or not seq.steps:
        return False
    if not _step_matches(seq.steps[-1], current):
        return False
    earlier = seq.steps[:-1]
    if not earlier:
        return True
    window = _window(history, seq.within)
    idx = 0
    for entry in window:
        if idx >= len(earlier):
            break
        if _step_matches(earlier[idx], entry):
            idx += 1
    return idx == len(earlier)


def evaluate_sequences(
    sequences: list[CompiledSequence], history: list[HistoryEntry], current: HistoryEntry
) -> Verdict | None:
    fired = [seq for seq in sequences if matches(seq, history, current)]
    if not fired:
        return None

    winner = max(fired, key=lambda s: (_ACTION_STRENGTH.get(s.action, 0), s.risk))
    risk = max(seq.risk for seq in fired)
    evidence: list[str] = []
    for seq in fired:
        names = " -> ".join(step.name or step.class_ or "?" for step in seq.steps)
        evidence.append(f"sequence:{seq.id} matched [{names}] action:{seq.action}")
        if seq.compliance:
            evidence[-1] += f" compliance:{','.join(seq.compliance)}"
    if winner.message:
        evidence.append(f"message:{winner.message}")

    action = VerdictAction.DENY if winner.action == "deny" else (
        VerdictAction.HOLD if winner.action == "hold" else VerdictAction.ALLOW
    )
    return Verdict(action=action, risk=risk, evidence=evidence, rule_id=f"sequence:{winner.id}", stage="tool_gate")
