"""Document access: deterministic and rule-free by design (05-POLICY-ENGINE.md
§7.3) — a team that classifies documents is protected whether or not anyone
remembers to author a rule.

Identity comes from the CALL's argument values, never the content: classifying
by content would require fetching the document first, which is the thing
being prevented.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from typing import Any

from llmshield.engine.types import Verdict, VerdictAction


def walk_strings(value: Any):
    """Recursively yields every string found in a (possibly nested) argument value."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from walk_strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from walk_strings(v)


@dataclass
class DocHit:
    classification: str
    matched_value: str


def classify_documents(args: Any, classifications: dict[str, list[str]]) -> list[DocHit]:
    """Case-insensitive glob match over every argument string, never the content."""
    hits: list[DocHit] = []
    values = list(walk_strings(args))
    for classification, patterns in classifications.items():
        for value in values:
            if any(fnmatch.fnmatch(value.lower(), pattern.lower()) for pattern in patterns):
                hits.append(DocHit(classification=classification, matched_value=value))
    return hits


@dataclass
class DocumentAccessResult:
    verdict: Verdict | None  # set only on denial; None means inert or fully authorized
    evidence: list[str] = field(default_factory=list)  # authorized reads are audited too
    ids: list[str] = field(default_factory=list)
    classification: str = ""
    authorized: bool = True


def evaluate_document_access(
    args: Any,
    documents_spec: dict,
    user_role: str,
) -> DocumentAccessResult:
    classifications = documents_spec.get("classifications") or {}
    if not classifications:
        return DocumentAccessResult(verdict=None)

    hits = classify_documents(args, classifications)
    if not hits:
        return DocumentAccessResult(verdict=None)  # the common case stays free

    access = documents_spec.get("access") or {}
    on_unknown_role = documents_spec.get("on_unknown_role", "deny")
    action = documents_spec.get("action", "deny")

    ids = [hit.matched_value for hit in hits]
    evidence: list[str] = []

    for hit in hits:
        allowed_roles = access.get(hit.classification)
        if not allowed_roles:
            evidence.append(
                f"doc_access:denied doc={hit.matched_value} class={hit.classification} "
                f"role={user_role or '<none>'} reason=no_role_is_granted_this_class"
            )
            return _denial(action, evidence, ids, hit.classification)

        if not user_role:
            if on_unknown_role == "allow":
                evidence.append(
                    f"doc_access:allowed doc={hit.matched_value} class={hit.classification} "
                    f"role=<none> reason=on_unknown_role:allow"
                )
                continue
            evidence.append(
                f"doc_access:denied doc={hit.matched_value} class={hit.classification} "
                f"role=<none> required={allowed_roles} "
                f"reason=caller_sent_no_role (send X-LLMShield-User-Role)"
            )
            return _denial(action, evidence, ids, hit.classification)

        if user_role not in allowed_roles:
            evidence.append(
                f"doc_access:denied doc={hit.matched_value} class={hit.classification} "
                f"role={user_role} required={allowed_roles}"
            )
            return _denial(action, evidence, ids, hit.classification)

        evidence.append(
            f"doc_access:allowed doc={hit.matched_value} class={hit.classification} role={user_role}"
        )

    return DocumentAccessResult(
        verdict=None, evidence=evidence, ids=ids, classification=hits[-1].classification, authorized=True
    )


def _denial(action: str, evidence: list[str], ids: list[str], classification: str) -> DocumentAccessResult:
    verdict = Verdict(
        action=VerdictAction.DENY if action == "deny" else VerdictAction.HOLD,
        risk=0.8,
        evidence=list(evidence),
        rule_id=f"doc-access:{classification}",
        stage="tool_gate",
    )
    return DocumentAccessResult(
        verdict=verdict, evidence=evidence, ids=ids, classification=classification, authorized=False
    )
