"""Loading: policy set / envelope / legacy flat file auto-detection, merge,
validate, compile, and mtime-watched hot reload (05-POLICY-ENGINE.md §4).

A bad edit never replaces a good ruleset: parse -> compose -> validate ->
only then swap the compiled artifacts atomically.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

import yaml

from llmshield.engine.policy.compiler import CompiledRuleSet, compile_ruleset
from llmshield.engine.policy.merge import merge_documents
from llmshield.engine.policy.schema import PolicyDocument
from llmshield.engine.policy.validator import ValidationReport, validate_composed, validate_document

_ENVELOPE_MARKERS = {"schema_version", "kind", "rules", "sequences", "settings"}
_SETTINGS_KEYS = {"mode", "pipelines", "pii", "injection", "trust", "thresholds", "a2a", "documents"}


def detect_shape(raw: dict) -> str:
    if "policy_set" in raw:
        return "policy_set"
    if _ENVELOPE_MARKERS & raw.keys():
        return "envelope"
    return "legacy"


def _convert_legacy_sequences(tools_raw: dict) -> list[dict]:
    sequences = []
    for i, seq in enumerate(tools_raw.get("sequences", []) or []):
        name = seq.get("name", f"legacy-seq-{i}")
        deny = seq.get("deny", {})
        after = deny.get("after", {})
        then = deny.get("then", {})
        sequences.append({
            "id": name,
            "name": name,
            "severity": "critical",
            "steps": [
                {"match": {k: v for k, v in after.items() if k in ("name", "class", "tags")}},
                {"match": {k: v for k, v in then.items() if k in ("name", "class", "tags")}},
            ],
            "within": "session",
            "action": "deny",
        })
    return sequences


def adapt_legacy(raw: dict, doc_id: str, is_baseline: bool) -> dict:
    """The organizers' skeleton shape -> an envelope document."""
    settings: dict[str, Any] = {key: raw[key] for key in _SETTINGS_KEYS if key in raw}
    tools_raw = raw.get("tools", {}) or {}
    tools = {
        "default_class": tools_raw.get("default_class", "unknown"),
        "classes": tools_raw.get("classes", {}) or {},
        "registry": tools_raw.get("registry", {}) or {},
    }
    metadata: dict[str, Any] = {}
    if "compliance" in raw:
        metadata["legacy_compliance"] = raw["compliance"]  # no enforcement; preserved as metadata

    return {
        "schema_version": "1.0",
        "kind": "baseline" if is_baseline else "policy",
        "id": doc_id,
        "name": doc_id,
        "metadata": metadata,
        "settings": settings,
        "tools": tools,
        "rules": raw.get("rules", []) or [],
        "sequences": _convert_legacy_sequences(tools_raw),
    }


def _doc_id_from_path(path: str) -> str:
    base = os.path.splitext(os.path.basename(path))[0]
    return base.lower().replace("_", "-")


def parse_document(path: str) -> PolicyDocument:
    with open(path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    shape = detect_shape(raw)
    doc_id = _doc_id_from_path(path)
    is_baseline = doc_id == "baseline"
    if shape == "legacy":
        raw = adapt_legacy(raw, doc_id, is_baseline)
    else:
        raw.setdefault("id", doc_id)
        if is_baseline:
            raw.setdefault("kind", "baseline")
    return PolicyDocument(**raw)


def resolve_member_paths(root_path: str) -> list[str]:
    """Returns the ordered list of every file to watch: the root file itself
    if it's a document, or every member if it's a policy set."""
    if not os.path.exists(root_path):
        return [root_path]
    with open(root_path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    if detect_shape(raw) == "policy_set":
        base_dir = os.path.dirname(root_path)
        return [os.path.join(base_dir, member) for member in raw["policy_set"]]
    return [root_path]


@dataclass
class LoadResult:
    ruleset: CompiledRuleSet
    report: ValidationReport
    member_paths: list[str]
    mtimes: dict[str, float] = field(default_factory=dict)


def load(root_path: str) -> LoadResult:
    """Parse -> validate each document -> merge -> validate composed -> compile."""
    member_paths = resolve_member_paths(root_path)
    docs: list[tuple[PolicyDocument, str]] = []
    report = ValidationReport()
    mtimes: dict[str, float] = {}

    for path in member_paths:
        mtimes[path] = os.path.getmtime(path) if os.path.exists(path) else 0.0
        if not os.path.exists(path):
            report.errors.append(f"{path}: file not found")
            continue
        try:
            doc = parse_document(path)
        except Exception as exc:  # noqa: BLE001 - surfaced as a validation error, not a crash
            report.errors.append(f"{path}: failed to parse — {exc}")
            continue
        docs.append((doc, os.path.basename(path)))
        report.extend(validate_document(doc, source=os.path.basename(path)))

    if not report.ok:
        return LoadResult(ruleset=_empty_ruleset(), report=report, member_paths=member_paths, mtimes=mtimes)

    merged = merge_documents(docs)
    report.errors.extend(merged.errors)
    report.warnings.extend(merged.warnings)

    mode = merged.resolved.get("settings", {}).get("mode", "enforce")
    ruleset = compile_ruleset(
        mode=mode,
        resolved=merged.resolved,
        rules=merged.rules,
        sequences=merged.sequences,
        tool_classes=merged.tool_classes,
        tool_registry=merged.tool_registry,
        default_class=merged.default_class,
        documents=merged.documents,
        provenance=merged.provenance,
        compliance_index=merged.compliance_index,
    )
    report.extend(validate_composed(ruleset))

    if not report.ok:
        return LoadResult(ruleset=_empty_ruleset(), report=report, member_paths=member_paths, mtimes=mtimes)

    return LoadResult(ruleset=ruleset, report=report, member_paths=member_paths, mtimes=mtimes)


def _empty_ruleset() -> CompiledRuleSet:
    return compile_ruleset(
        mode="enforce", resolved={}, rules=[], sequences=[], tool_classes={},
        tool_registry={}, default_class="unknown", documents={}, provenance={}, compliance_index={},
    )


class PolicyLoader:
    """Hot-reload wrapper: watches mtimes, keeps the last good compiled
    ruleset, and only swaps on a clean parse + validate."""

    def __init__(self, root_path: str) -> None:
        self.root_path = root_path
        self._result: LoadResult | None = None
        self.last_report: ValidationReport = ValidationReport()
        self.reload()

    def _current_mtimes(self) -> dict[str, float]:
        try:
            member_paths = resolve_member_paths(self.root_path)
        except OSError:
            return {}
        return {p: (os.path.getmtime(p) if os.path.exists(p) else 0.0) for p in member_paths}

    def changed(self) -> bool:
        if self._result is None:
            return True
        return self._current_mtimes() != self._result.mtimes

    def reload(self) -> ValidationReport:
        result = load(self.root_path)
        self.last_report = result.report
        if result.report.ok:
            self._result = result
        elif self._result is None:
            # No good config has ever loaded: fall back to safe (empty) defaults.
            self._result = LoadResult(
                ruleset=_empty_ruleset(), report=result.report,
                member_paths=result.member_paths, mtimes=result.mtimes,
            )
        return result.report

    def get(self) -> CompiledRuleSet:
        if self.changed():
            self.reload()
        assert self._result is not None
        return self._result.ruleset
