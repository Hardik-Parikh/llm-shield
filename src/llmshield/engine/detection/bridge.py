"""The detection bridge: runs Tier 1 (fusion with later tiers arrives in M9),
and produces the policy-visible `detections` dict — only keys that carry
signal, so `exists` conditions behave correctly (03-DATA-MODEL.md §3.3).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from llmshield.engine.detection import egress as egress_detection
from llmshield.engine.detection import tier1


@dataclass
class DetectionContext:
    detections: dict[str, Any]
    matches: list[tier1.PIIMatch]
    injection_flags: set[str]
    egress_flags: set[str]
    evidence: list[str] = field(default_factory=list)
    tier1_ran: bool = True
    tier2_ran: bool = False
    tier2_score: float = 0.0
    tier3_ran: bool = False
    ner_ran: bool = False


def fuse_risk(*risks: float) -> float:
    """Risk only ever rises through the cascade (06-AI-DETECTION.md §1)."""
    return max([0.0, *risks])


def run_ingress(text: str, is_tool_result: bool = False) -> DetectionContext:
    injection = tier1.detect_injection(text, is_tool_result=is_tool_result)
    pii_matches = [m for m in tier1.detect_pii(text) if m.accepted]
    secret_matches = tier1.detect_secrets(text)
    regions = tier1.code_regions(text)

    detections: dict[str, Any] = {"injection_risk": injection.risk}
    evidence: list[str] = []

    if injection.subtypes:
        evidence.append(f"injection_subtypes:{','.join(injection.subtypes)}")
    for flag in sorted(injection.flags):
        evidence.append(f"flag:{flag}")

    pii_types = sorted({m.entity for m in pii_matches})
    if pii_types:
        detections["pii_types"] = pii_types
        for m in pii_matches:
            suffix = "_IN_CODE_BLOCK" if tier1.in_code_block(regions, m.start, m.end) else ""
            evidence.append(f"flag:PII_{m.entity.upper()}{suffix}")

    secret_types = sorted({m.entity for m in secret_matches})
    if secret_types:
        detections["secret_types"] = secret_types
        detections["secret_count"] = len(secret_matches)
        for m in secret_matches:
            evidence.append(f"flag:SECRET_{m.entity.upper()}")

    return DetectionContext(
        detections=detections,
        matches=pii_matches + secret_matches,
        injection_flags=injection.flags,
        egress_flags=set(),
        evidence=evidence,
    )


def run_egress(
    text: str,
    system_prompt: str = "",
    approved_domains: set[str] | None = None,
) -> DetectionContext:
    injection = tier1.detect_injection(text)
    pii_matches = [m for m in tier1.detect_pii(text) if m.accepted]
    secret_matches = tier1.detect_secrets(text)
    leaks = egress_detection.detect_egress_leaks(text, approved_domains=approved_domains)
    similarity = egress_detection.system_prompt_similarity(text, system_prompt)

    detections: dict[str, Any] = {"injection_risk": injection.risk}
    evidence: list[str] = []

    pii_types = sorted({m.entity for m in pii_matches})
    if pii_types:
        detections["pii_types"] = pii_types

    secret_types = sorted({m.entity for m in secret_matches})
    if secret_types:
        detections["secret_types"] = secret_types
        detections["secret_count"] = len(secret_matches)

    if leaks.stack_trace:
        detections["stack_trace"] = True
    if leaks.sql_dump:
        detections["sql_dump"] = True
    if leaks.system_prompt_leak:
        detections["system_prompt_leak"] = True
    if leaks.unapproved_url:
        detections["unapproved_url"] = True
    if similarity:
        detections["system_prompt_similarity"] = similarity

    # A hard structural leak (stack trace / system-prompt dump) is withheld
    # whole — per-entity PII flags would be noise on a response withheld entirely.
    is_structural_leak = leaks.stack_trace or leaks.system_prompt_leak
    if is_structural_leak:
        for f in sorted(leaks.flags):
            evidence.append(f"flag:{f}")
    else:
        for m in pii_matches:
            evidence.append(f"flag:PII_{m.entity.upper()}_IN_EGRESS")
        for m in secret_matches:
            evidence.append(f"flag:SECRET_{m.entity.upper()}")
        for f in sorted(leaks.flags):
            evidence.append(f"flag:{f}")

    return DetectionContext(
        detections=detections,
        matches=pii_matches + secret_matches,
        injection_flags=injection.flags,
        egress_flags=leaks.flags,
        evidence=evidence,
    )
