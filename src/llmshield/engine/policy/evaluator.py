"""PolicyEngine.evaluate(stage, context) -> Verdict (05-POLICY-ENGINE.md §7).

Every stage runs the rule engine. `tool_gate` additionally enriches the
context (class + tags, args_text, target_domain, document.*, history.*)
and collects three more evaluators — the class gate, document access, and
the sequence matcher — combining all results by strongest-action-wins.

Mode gating is deliberately NOT done here — `_apply_mode` in pipeline.py is
the single place a verdict becomes the enforced action (02-ARCHITECTURE.md
§11.3). A bare `evaluate()` call always returns the raw policy verdict.
"""

from __future__ import annotations

import json
import re
from typing import Any

from llmshield.engine.policy.compiler import CompiledRuleSet, CompiledToolRegistryEntry
from llmshield.engine.policy.doc_access import evaluate_document_access
from llmshield.engine.policy.sequences import HistoryEntry, evaluate_sequences
from llmshield.engine.types import VERDICT_ACTION_STRENGTH, Verdict, VerdictAction

_ACTION_STRENGTH = {"deny": 4, "hold": 3, "transform": 2, "audit": 1, "allow": 0}
_RULE_TO_VERDICT_ACTION = {
    "deny": VerdictAction.DENY,
    "hold": VerdictAction.HOLD,
    "transform": VerdictAction.TRANSFORM,
    "audit": VerdictAction.ALLOW,
    "allow": VerdictAction.ALLOW,
}

# Inherent danger per class category — independent of the class's configured
# action, so a "destructive" tool a team foolishly allows still reports risk 0.9.
_CLASS_RISK = {"read": 0.3, "write": 0.5, "destructive": 0.9, "external_egress": 0.7, "unknown": 0.6}

_HEURISTIC_KEYWORDS: list[tuple[str, tuple[str, ...]]] = [
    ("destructive", ("delete", "drop", "destroy", "remove", "truncate", "purge")),
    ("external_egress", ("send", "email", "http", "request", "post", "upload", "publish")),
    ("write", ("write", "update", "insert", "create", "set")),
    ("read", ("read", "get", "query", "fetch", "list", "search")),
]

_URL_RE = re.compile(r"https?://([^/\s\"'>]+)")
_EMAIL_RE = re.compile(r"[\w.+-]+@([\w-]+\.[\w.-]+)")


_TOKEN_RE = re.compile(r"[a-z0-9]+")


def classify_tool(
    tool_registry: dict[str, CompiledToolRegistryEntry], default_class: str, name: str
) -> tuple[str, list[str]]:
    """Registry entry -> keyword heuristic -> default_class (05 §7.1).

    The heuristic matches whole name tokens, not substrings — otherwise
    "widget" false-triggers the "get" keyword and misclassifies as read.
    """
    entry = tool_registry.get(name)
    if entry is not None:
        return entry.class_, list(entry.tags)
    tokens = set(_TOKEN_RE.findall(name.lower()))
    for class_name, keywords in _HEURISTIC_KEYWORDS:
        if tokens & set(keywords):
            return class_name, []
    return default_class, []


def class_risk(class_name: str) -> float:
    return _CLASS_RISK.get(class_name, _CLASS_RISK["unknown"])


def _walk_strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _walk_strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _walk_strings(v)


def extract_target_domain(args: Any) -> str:
    """Walks every string argument (recursively) for the first URL host or
    email domain — this is what a domain allowlist is checked against."""
    for value in _walk_strings(args):
        match = _URL_RE.search(value)
        if match:
            return match.group(1).lower()
        match = _EMAIL_RE.search(value)
        if match:
            return match.group(1).lower()
    return ""


def _domain_matches(domain: str, approved: list[str]) -> bool:
    domain = domain.lower()
    return any(domain == d.lower() or domain.endswith("." + d.lower()) for d in approved)


class PolicyEngine:
    def __init__(self, ruleset: CompiledRuleSet) -> None:
        self.ruleset = ruleset

    def evaluate(self, stage: str, context: dict) -> Verdict:
        ctx = dict(context)
        ctx["stage"] = stage
        ctx.setdefault("mode", self.ruleset.mode)

        if stage == "tool_gate":
            return self._evaluate_tool_gate(ctx)
        return self._rule_engine_verdict(stage, ctx)

    # ---- rule engine (every stage) ---------------------------------------

    def _rule_engine_verdict(self, stage: str, ctx: dict) -> Verdict:
        matched = [
            rule for rule in self.ruleset.rules_by_stage.get(stage, [])
            if rule.enabled and rule.predicate(ctx)
        ]
        if not matched:
            return Verdict(action=VerdictAction.ALLOW, stage=stage)

        winner = max(matched, key=lambda r: (_ACTION_STRENGTH[r.action], r.priority))
        risk = max(r.risk for r in matched)
        evidence: list[str] = []
        for rule in matched:
            line = f"rule:{rule.id} action:{rule.action} severity:{rule.severity}"
            if rule.compliance:
                line += f" compliance:{','.join(rule.compliance)}"
            if rule.findings:
                line += f" findings:{','.join(rule.findings)}"
            evidence.append(line)
            if rule.action == "audit":
                evidence.append(f"audit:{rule.id}")
        if winner.message:
            evidence.append(f"message:{winner.message}")

        return Verdict(
            action=_RULE_TO_VERDICT_ACTION[winner.action],
            risk=risk,
            evidence=evidence,
            rule_id=winner.id,
            stage=stage,
        )

    # ---- tool_gate: enrich, then rule engine + class gate + doc access + sequences

    def _evaluate_tool_gate(self, ctx: dict) -> Verdict:
        tool = ctx.get("tool", {})
        name = tool.get("name", "")
        args = tool.get("arguments") or {}

        class_name, tags = classify_tool(self.ruleset.tool_registry, self.ruleset.default_class, name)
        target_domain = extract_target_domain(args)

        ctx["tool"] = {
            "name": name,
            "class": class_name,
            "tags": tags,
            "args_text": json.dumps(args, sort_keys=True, default=str),
            "target_domain": target_domain,
            "args": args,
        }

        history: list[HistoryEntry] = []
        for entry in ctx.get("history_entries", []):
            h_name = entry.get("name", "")
            h_args = entry.get("arguments") or {}
            h_class, h_tags = classify_tool(self.ruleset.tool_registry, self.ruleset.default_class, h_name)
            history.append(HistoryEntry(name=h_name, class_=h_class, tags=h_tags, args=h_args))

        ctx["history"] = {
            "tool_names": [h.name for h in history],
            "classes": [h.class_ for h in history],
            "tags": sorted({t for h in history for t in h.tags}),
        }

        user_role = ctx.get("session", {}).get("user_role", "")
        doc_result = evaluate_document_access(args, self.ruleset.documents, user_role)
        ctx["document"] = {
            "ids": doc_result.ids,
            "classification": doc_result.classification,
            "authorized": doc_result.authorized,
        }

        current = HistoryEntry(name=name, class_=class_name, tags=tags, args=args)
        sequence_verdict = evaluate_sequences(self.ruleset.sequences, history, current)

        class_verdict = self._class_gate(name, class_name, target_domain)
        rule_verdict = self._rule_engine_verdict("tool_gate", ctx)

        results = [rule_verdict, class_verdict]
        if doc_result.verdict is not None:
            results.append(doc_result.verdict)
        if sequence_verdict is not None:
            results.append(sequence_verdict)

        winner = max(results, key=lambda v: (VERDICT_ACTION_STRENGTH[v.action], v.risk))
        risk = max(v.risk for v in results)

        evidence: list[str] = list(rule_verdict.evidence)
        evidence.extend(class_verdict.evidence)
        evidence.extend(doc_result.evidence)
        if sequence_verdict is not None:
            evidence.extend(sequence_verdict.evidence)

        return Verdict(action=winner.action, risk=risk, evidence=evidence, rule_id=winner.rule_id, stage="tool_gate")

    def _class_gate(self, name: str, class_name: str, target_domain: str) -> Verdict:
        spec = self.ruleset.tool_classes.get(class_name)
        if spec is None:
            return Verdict(
                action=VerdictAction.DENY,
                risk=class_risk(class_name),
                evidence=[f"tool-class:{class_name} has no policy — fail-closed deny"],
                rule_id=f"class:{class_name}",
                stage="tool_gate",
            )

        base_risk = class_risk(class_name)
        evidence: list[str] = []

        if spec.approved_domains is not None and target_domain:
            if _domain_matches(target_domain, spec.approved_domains):
                evidence.append(f"domain:{target_domain} is on the approved list")
                evidence.append(f"tool:{name} class:{class_name} class-action:allow")
                return Verdict(
                    action=VerdictAction.ALLOW, risk=base_risk / 2, evidence=evidence,
                    rule_id=f"class:{class_name}", stage="tool_gate",
                )
            evidence.append(f"domain:{target_domain} is NOT on the approved list")

        action_map = {"allow": VerdictAction.ALLOW, "hold": VerdictAction.HOLD, "deny": VerdictAction.DENY}
        evidence.append(f"tool:{name} class:{class_name} class-action:{spec.action}")
        return Verdict(
            action=action_map[spec.action], risk=base_risk, evidence=evidence,
            rule_id=f"class:{class_name}", stage="tool_gate",
        )
