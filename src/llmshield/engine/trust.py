"""Session trust, the circuit breaker, and the band arithmetic adaptive mode
postures on (07-ENFORCEMENT-TRUST.md §2-3).

Everything here is deterministic — arithmetic, counters and a sliding window.
No model is involved in any decision in this module. NO http imports.

Two scores answer two different questions. This module owns the first
("is this caller behaving?", per session, moved by detectors). The second
("is this action routine for this team?", per tool, moved only by human
reviewers) is a later milestone; `may_relax` holds the floors it will have
to clear.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime

from llmshield.engine.types import EvaluationSession, Verdict, VerdictAction, severity_from_risk

# Band floors. Not a config default that can be dropped: a team may raise or
# lower a floor, but the four bands themselves are the vocabulary the adaptive
# posture is written in.
DEFAULT_BANDS: dict[str, float] = {"autonomous": 80.0, "guarded": 40.0, "supervised": 15.0}
DEFAULT_PENALTIES: dict[str, float] = {"low": 5.0, "medium": 15.0, "high": 30.0, "critical": 50.0}
DEFAULT_RECOVERY = 2.0

# Strictest first. `stricter_band` walks left; there is nothing stricter than
# quarantined, so an escalated breaker cannot push a session off the end.
BAND_ORDER: tuple[str, ...] = ("quarantined", "supervised", "guarded", "autonomous")

# A hold riskier than this is never relaxed, whatever any reputation says.
# With the shipped class risks that means `destructive` (0.9) always reaches
# a human — and `external_egress` (0.7) does too, via the destructive/class
# floors in `may_relax`.
RELAX_RISK_CEILING = 0.8

MIN_SAMPLE = 4
FEED_RING = 200


def band_for(score: float, bands: dict[str, float] | None = None) -> str:
    """The band a trust score sits in. Highest floor the score clears wins."""
    thresholds = {**DEFAULT_BANDS, **(bands or {})}
    for name, floor in sorted(thresholds.items(), key=lambda kv: kv[1], reverse=True):
        if score >= floor:
            return name
    return "quarantined"


def stricter_band(band: str) -> str:
    """One band stricter — how an ESCALATED breaker tightens every session at
    once (07 §1.3), without anyone editing a policy."""
    try:
        return BAND_ORDER[max(0, BAND_ORDER.index(band) - 1)]
    except ValueError:
        return "quarantined"


@dataclass(frozen=True)
class TrustConfig:
    bands: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_BANDS))
    penalties: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_PENALTIES))
    recovery: float = DEFAULT_RECOVERY

    @classmethod
    def from_resolved(cls, resolved: dict | None) -> TrustConfig:
        """Reads `settings.trust` out of a resolved policy. Every key is
        optional — the merge keeps only what a document actually set — so
        each one falls back to the shipped default independently."""
        spec = ((resolved or {}).get("settings", {}) or {}).get("trust", {}) or {}
        return cls(
            bands={**DEFAULT_BANDS, **(spec.get("bands") or {})},
            penalties={**DEFAULT_PENALTIES, **(spec.get("penalties") or {})},
            recovery=float(spec.get("recovery_per_clean_request", DEFAULT_RECOVERY)),
        )


def is_violation(verdict: Verdict) -> bool:
    """A violation is what the POLICY wanted to block — `intended_action`, not
    the action that survived the mode. In monitor this is the whole point: a
    flagged request counted as clean would let trust *recover* after an
    injection and the violation rate read 0% (07 §1.1)."""
    return verdict.intended_action == VerdictAction.DENY


def is_pending_hold(verdict: Verdict) -> bool:
    """A HOLD nobody has answered yet. It is a question, not a failure — the
    resolution is what counts (07 §4.1). A trust-relaxed 'hold' is not
    pending: it was already answered, by the team's own reviewers."""
    return verdict.intended_action == VerdictAction.HOLD and verdict.relaxed_by is None


def apply_outcome(session: EvaluationSession, verdict: Verdict, config: TrustConfig) -> str | None:
    """Session bookkeeping for one decision (07 §2.1). Returns the effect
    applied, for the caller's evidence/telemetry.

    Three cases, each deliberate:
      - a violation costs trust in proportion to severity;
      - a pending HOLD moves nothing — see `is_pending_hold`;
      - a trust-relaxed allow moves nothing, because the team's reviewers
        already answered it by hand. Counting it as a violation would drain
        the trust of exactly the sessions the reputation exists to stop
        interrupting, until they hit `supervised` and got denied outright —
        the feature would defeat itself.
    """
    session.request_count += 1
    session.updated_at = datetime.now(UTC)

    if is_violation(verdict):
        session.violation_count += 1
        penalty = config.penalties.get(severity_from_risk(verdict.risk), DEFAULT_PENALTIES["medium"])
        session.trust_score = max(0.0, session.trust_score - penalty)
        return "penalty"

    relaxed = verdict.relaxed_by is not None
    if verdict.action == VerdictAction.ALLOW and not relaxed and not is_pending_hold(verdict):
        session.trust_score = min(100.0, session.trust_score + config.recovery)
        return "recovery"

    return None


def may_relax(
    verdict: Verdict, *, band: str, breaker_state: str, tool_class: str | None
) -> bool:
    """The floors an auto-approval must clear, checked BEFORE any reputation
    score is read (07 §5.2) — so nothing can ever accumulate past them.

    Its one caller, auto-approval from tool trust, arrives with the tool-trust
    store. The floors live here, and are tested here, so there is exactly one
    place they can be checked and exactly one place to change them.
    """
    if verdict.action != VerdictAction.HOLD:
        return False  # a DENY is never relaxed, and an ALLOW has nothing to relax
    if tool_class is None:
        return False  # only the tool gate can spend tool trust; no tool, no attribution
    if tool_class == "destructive":
        return False  # a policy floor, not a heuristic: 1st call and 1000th both reach a human
    if verdict.risk > RELAX_RISK_CEILING:
        return False
    if band != "autonomous":
        return False  # both scores must agree; a distrusted session still denies
    return breaker_state == "closed"  # an escalated breaker suspends all of it


@dataclass
class BreakerConfig:
    window_seconds: float = 120.0
    escalate_at: float = 0.20
    lockdown_at: float = 0.40

    @classmethod
    def from_resolved(cls, resolved: dict | None) -> BreakerConfig:
        spec = ((resolved or {}).get("settings", {}) or {}).get("thresholds", {}) or {}
        return cls(
            window_seconds=float(spec.get("breach_check_window_seconds", 120)),
            escalate_at=float(spec.get("escalate_when_violation_rate", 0.20)),
            lockdown_at=float(spec.get("lockdown_when", 0.40)),
        )


class CircuitBreaker:
    """Per team, in-memory, a sliding window over *screened* decisions.

    The state is recomputed on every record and every read rather than latched,
    which is what makes recovery automatic: entries age out of the window and
    the team walks back down through escalated to closed on its own, with no
    reset call and nobody watching.
    """

    def __init__(self, config: BreakerConfig | None = None) -> None:
        self.config = config or BreakerConfig()
        self._window: deque[tuple[float, bool]] = deque()
        self._feed: deque[dict] = deque(maxlen=FEED_RING)
        self.total = 0
        self.violations = 0

    def configure(self, config: BreakerConfig) -> None:
        """Thresholds come from the team's policy, which hot-reloads — so they
        are re-applied per request rather than frozen at construction."""
        self.config = config

    def _prune(self) -> None:
        cutoff = time.monotonic() - self.config.window_seconds
        while self._window and self._window[0][0] < cutoff:
            self._window.popleft()

    def record(self, *, violation: bool, event: dict | None = None, counted: bool = True) -> str:
        """`counted=False` is feed-only: the decision is shown and audited but
        never enters the window. That is what a lockdown denial is — counting
        it would perpetuate the lockdown and a lull could never recover.
        """
        if counted:
            self._window.append((time.monotonic(), violation))
            self.total += 1
            if violation:
                self.violations += 1
        if event is not None:
            self._feed.append(event)
        return self.state()

    @property
    def sample(self) -> int:
        self._prune()
        return len(self._window)

    def violation_rate(self) -> float:
        self._prune()
        if not self._window:
            return 0.0
        return sum(1 for _, v in self._window if v) / len(self._window)

    def state(self) -> str:
        """closed -> escalated -> lockdown. Below the minimum sample the rate
        is not evidence of anything, so a team's first denial cannot lock it
        out of its own gateway."""
        rate = self.violation_rate()  # prunes
        if len(self._window) < MIN_SAMPLE:
            return "closed"
        if rate >= self.config.lockdown_at:
            return "lockdown"
        if rate >= self.config.escalate_at:
            return "escalated"
        return "closed"

    def feed(self, limit: int) -> list[dict]:
        """Most recent first."""
        return list(self._feed)[-limit:][::-1]

    def reset(self) -> None:
        self._window.clear()
        self._feed.clear()
        self.total = 0
        self.violations = 0


class BreakerHub:
    """team_id -> CircuitBreaker. No global instance; tenant isolation is structural."""

    def __init__(self) -> None:
        self._breakers: dict[str, CircuitBreaker] = {}

    def get(self, team_id: str) -> CircuitBreaker:
        if team_id not in self._breakers:
            self._breakers[team_id] = CircuitBreaker()
        return self._breakers[team_id]


class SessionHub:
    """`team_id:session_id` -> EvaluationSession (07 §2): the key is the trust
    key, so one team's session can never read or move another's score.

    The session object itself carries the trust state, so there is a single
    copy of it — telemetry projects these, it does not keep its own tally
    that could drift from what enforcement actually used.
    """

    def __init__(self) -> None:
        self._sessions: dict[str, dict[str, EvaluationSession]] = {}

    def get(self, team_id: str, session_id: str) -> EvaluationSession:
        team_sessions = self._sessions.setdefault(team_id, {})
        if session_id not in team_sessions:
            team_sessions[session_id] = EvaluationSession(session_id=session_id, team_id=team_id)
        return team_sessions[session_id]

    def sessions(self, team_id: str) -> list[EvaluationSession]:
        return list(self._sessions.get(team_id, {}).values())

    def clear(self, team_id: str) -> None:
        self._sessions.pop(team_id, None)
