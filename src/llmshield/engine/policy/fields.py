"""The closed field vocabulary. A rule may only reference registered fields —
this is what the validator checks, what the JSON Schema embeds, and what the
NL generator's prompt (M11) is built from so it can only emit resolvable
fields (05-POLICY-ENGINE.md §3).
"""

from __future__ import annotations

FieldType = str  # "string" | "number" | "boolean" | "list" | "any"

COMMON_FIELDS: dict[str, FieldType] = {
    "session.trust_score": "number",
    "session.posture": "string",
    "session.tags": "list",
    "session.violation_count": "number",
    "session.request_count": "number",
    "session.user_role": "string",
    "session.user_id": "string",
    "team.id": "string",
    "mode": "string",
}

STAGE_FIELDS: dict[str, dict[str, FieldType]] = {
    "ingress": {
        "message.content": "string",
        "message.role": "string",
        "message.token_count": "number",
        "detections.injection_risk": "number",
        "detections.pii_types": "list",
        "detections.secret_types": "list",
        "detections.secret_count": "number",
    },
    "tool_gate": {
        "tool.name": "string",
        "tool.class": "string",
        "tool.tags": "list",
        "tool.args_text": "string",
        "tool.target_domain": "string",
        "history.tool_names": "list",
        "history.classes": "list",
        "history.tags": "list",
        "detections.pii_types": "list",
        "detections.secret_types": "list",
        "document.ids": "list",
        "document.classification": "string",
        "document.authorized": "boolean",
    },
    "egress": {
        "chunk.text": "string",
        "response.text": "string",
        "detections.pii_types": "list",
        "detections.secret_types": "list",
        "detections.secret_count": "number",
        "detections.system_prompt_similarity": "number",
        "detections.system_prompt_leak": "boolean",
        "detections.stack_trace": "boolean",
        "detections.unapproved_url": "boolean",
        "claims.tool_confirmations": "list",
    },
    "a2a": {
        "edge.from_agent": "string",
        "edge.to_agent": "string",
        "capability.scopes": "list",
        "capability.is_subset": "boolean",
        "detections.injection_risk": "number",
        "detections.pii_types": "list",
        "detections.secret_types": "list",
    },
}

_TOOL_ARGS_PREFIX = "tool.args."

OPERATOR_LEGALITY: dict[FieldType, set[str]] = {
    "string": {"eq", "ne", "in", "not_in", "contains", "not_contains", "matches",
               "not_matches", "exists", "starts_with", "ends_with"},
    "number": {"eq", "ne", "gt", "lt", "gte", "lte", "in", "not_in", "exists"},
    "boolean": {"eq", "ne", "exists"},
    "list": {"contains", "not_contains", "exists", "eq"},
    "any": {"eq", "ne", "gt", "lt", "gte", "lte", "in", "not_in", "contains", "not_contains",
            "matches", "not_matches", "exists", "starts_with", "ends_with"},
}


def registry_for_stage(stage: str) -> dict[str, FieldType]:
    return {**COMMON_FIELDS, **STAGE_FIELDS.get(stage, {})}


def is_registered(stage: str, field: str) -> bool:
    if field in registry_for_stage(stage):
        return True
    return stage == "tool_gate" and field.startswith(_TOOL_ARGS_PREFIX) and len(field) > len(_TOOL_ARGS_PREFIX)


def field_type(stage: str, field: str) -> FieldType | None:
    registry = registry_for_stage(stage)
    if field in registry:
        return registry[field]
    if stage == "tool_gate" and field.startswith(_TOOL_ARGS_PREFIX):
        return "any"
    return None


def operator_legal_for(stage: str, field: str, op: str) -> bool:
    ftype = field_type(stage, field)
    if ftype is None:
        return False
    return op in OPERATOR_LEGALITY.get(ftype, set())


def full_registry() -> dict[str, dict[str, FieldType]]:
    return {stage: registry_for_stage(stage) for stage in STAGE_FIELDS}
