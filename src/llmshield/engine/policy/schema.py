"""Pydantic v2 models: the single source of truth for the policy schema.

The validator validates instances of these, export_json_schema() is the
contract the NL generator (M11) and any UI form builder consume, and the
compiler (compiler.py) compiles them. `extra="forbid"` everywhere — a typo
in a policy file is an error, not a silently ignored key.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

SCHEMA_VERSION = "1.0"
SUPPORTED_SCHEMA_VERSIONS = {"1.0"}
MAX_CONDITION_DEPTH = 5
SEVERITY_RISK: dict[str, float] = {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 0.95}

Stage = Literal["ingress", "tool_gate", "egress", "a2a"]
Severity = Literal["low", "medium", "high", "critical"]
RuleAction = Literal["allow", "transform", "hold", "deny", "audit"]
SequenceAction = Literal["deny", "hold", "audit"]
PIIAction = Literal["block", "redact", "tokenize", "allow"]
ToolClassAction = Literal["allow", "hold", "deny"]
OnFailure = Literal["open", "closed"]

OPERATORS = (
    "eq", "ne", "gt", "lt", "gte", "lte", "in", "not_in", "contains", "not_contains",
    "matches", "not_matches", "exists", "starts_with", "ends_with",
)

_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
_REDOS_HEURISTIC = re.compile(r"\([^()]*[+*][^()]*\)\s*[+*{]")


def valid_id(value: str) -> str:
    if not _ID_PATTERN.match(value):
        raise ValueError(f"'{value}' is not a valid id (expected ^[a-z0-9][a-z0-9_-]{{1,63}}$)")
    return value


class _Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ConditionNode(_Base):
    # leaf
    field: str | None = None
    op: str | None = None
    value: Any = None
    # boolean node
    all: list[ConditionNode] | None = None
    any: list[ConditionNode] | None = None
    not_: ConditionNode | None = Field(default=None, alias="not")

    @model_validator(mode="after")
    def _exactly_one_form(self) -> ConditionNode:
        is_leaf = self.field is not None or self.op is not None
        boolean_forms = [f for f in (self.all, self.any, self.not_) if f is not None]
        if is_leaf and boolean_forms:
            raise ValueError("a condition node is either a leaf (field/op) or a boolean node, not both")
        if not is_leaf and not boolean_forms:
            raise ValueError("a condition node must be a leaf or exactly one of all/any/not")
        if len(boolean_forms) > 1:
            raise ValueError("a boolean condition node may set only one of all/any/not")
        if is_leaf:
            if self.field is None or self.op is None:
                raise ValueError("a leaf condition requires both 'field' and 'op'")
            if self.op not in OPERATORS:
                raise ValueError(f"unknown operator '{self.op}'")
            if self.op not in ("exists",) and self.value is None:
                raise ValueError(f"operator '{self.op}' requires a 'value'")
            if self.op in ("in", "not_in") and not isinstance(self.value, list):
                raise ValueError(f"operator '{self.op}' requires a list value")
        if self.all is not None and len(self.all) == 0:
            raise ValueError("'all' must be non-empty")
        if self.any is not None and len(self.any) == 0:
            raise ValueError("'any' must be non-empty")
        return self

    def depth(self) -> int:
        children = self.all or self.any or ([self.not_] if self.not_ else [])
        if not children:
            return 1
        return 1 + max(c.depth() for c in children)


ConditionNode.model_rebuild()


class TransformSpec(_Base):
    type: Literal["redact", "tokenize", "rewrite"]
    params: dict[str, Any] = Field(default_factory=dict)


class RuleSpec(_Base):
    id: str
    name: str = ""
    description: str = ""
    stage: Stage
    severity: Severity = "medium"
    priority: int = Field(default=50, ge=0, le=1000)
    enabled: bool = True
    when: ConditionNode
    action: RuleAction
    on_timeout: Literal["allow", "deny"] | None = None
    transform: TransformSpec | None = None
    message: str | None = None
    remediation: str | None = None
    compliance: list[str] = Field(default_factory=list)
    findings: list[str] = Field(default_factory=list)
    risk: float | None = Field(default=None, ge=0.0, le=1.0)
    locked: bool = False

    @model_validator(mode="after")
    def _check(self) -> RuleSpec:
        valid_id(self.id)
        if self.when.depth() > MAX_CONDITION_DEPTH:
            raise ValueError(f"condition depth exceeds {MAX_CONDITION_DEPTH}")
        if self.action == "transform" and self.transform is None:
            raise ValueError("action 'transform' requires a 'transform' spec")
        if self.action != "transform" and self.transform is not None:
            raise ValueError("'transform' spec is only valid with action 'transform'")
        if self.on_timeout is not None and self.action != "hold":
            raise ValueError("'on_timeout' is only valid with action 'hold'")
        return self

    def effective_risk(self) -> float:
        return self.risk if self.risk is not None else SEVERITY_RISK[self.severity]


class SequenceStepMatch(_Base):
    name: str | None = None
    class_: str | None = Field(default=None, alias="class")
    tags: list[str] = Field(default_factory=list)
    args: ConditionNode | None = None

    @model_validator(mode="after")
    def _at_least_one(self) -> SequenceStepMatch:
        if not any([self.name, self.class_, self.tags, self.args]):
            raise ValueError("a sequence step match requires at least one of name/class/tags/args")
        return self


class SequenceStep(_Base):
    match: SequenceStepMatch


class SequenceWithinSeconds(_Base):
    seconds: int = Field(gt=0)


class SequenceWithinLastN(_Base):
    last_n_calls: int = Field(gt=0)


class SequenceSpec(_Base):
    id: str
    name: str = ""
    description: str = ""
    severity: Severity = "high"
    enabled: bool = True
    steps: list[SequenceStep]
    within: Literal["session"] | SequenceWithinLastN | SequenceWithinSeconds = "session"
    action: SequenceAction
    on_timeout: Literal["allow", "deny"] | None = None
    message: str | None = None
    compliance: list[str] = Field(default_factory=list)
    risk: float | None = Field(default=None, ge=0.0, le=1.0)
    locked: bool = False

    @model_validator(mode="after")
    def _check(self) -> SequenceSpec:
        valid_id(self.id)
        if len(self.steps) < 2:
            raise ValueError("a sequence requires at least 2 steps")
        return self

    def effective_risk(self) -> float:
        return self.risk if self.risk is not None else SEVERITY_RISK[self.severity]


class PIIEntitySpec(_Base):
    action: PIIAction = "tokenize"
    detector: str | None = None


class PIISpec(_Base):
    entities: dict[str, PIIEntitySpec] = Field(default_factory=dict)
    rehydrate_on_egress: bool = True


class PipelineSpec(_Base):
    enabled: bool = True
    on_failure: OnFailure = "closed"
    streaming_strategy: str | None = None


class TrustSpec(_Base):
    bands: dict[str, float] = Field(
        default_factory=lambda: {"autonomous": 80, "guarded": 40, "supervised": 15, "quarantined": 0}
    )
    penalties: dict[str, float] = Field(
        default_factory=lambda: {"low": 5.0, "medium": 15.0, "high": 30.0, "critical": 50.0}
    )
    recovery_per_clean_request: float = 2.0


class ThresholdsSpec(_Base):
    escalate_when_violation_rate: float = 0.20
    lockdown_when: float = 0.40
    breach_check_window_seconds: int = 120


class A2ASpec(_Base):
    require_capability_token: bool = True
    attenuation: str = "strict_subset"
    token_ttl_seconds: int = 3600


class DocumentsSpec(_Base):
    classifications: dict[str, list[str]] = Field(default_factory=dict)
    access: dict[str, list[str]] = Field(default_factory=dict)
    on_unknown_role: Literal["allow", "deny"] = "deny"
    action: Literal["deny", "hold"] = "deny"


class SettingsSpec(_Base):
    mode: Literal["monitor", "enforce", "adaptive"] = "enforce"
    pipelines: dict[str, PipelineSpec] = Field(default_factory=dict)
    pii: PIISpec = Field(default_factory=PIISpec)
    injection: dict[str, Any] = Field(default_factory=dict)
    trust: TrustSpec = Field(default_factory=TrustSpec)
    thresholds: ThresholdsSpec = Field(default_factory=ThresholdsSpec)
    a2a: A2ASpec = Field(default_factory=A2ASpec)
    documents: DocumentsSpec = Field(default_factory=DocumentsSpec)


class ToolClassSpec(_Base):
    action: ToolClassAction = "allow"
    rate_limit: str | None = None
    hitl_timeout: dict[str, Any] | None = None
    approved_domains: list[str] | None = None


class ToolRegistryEntry(_Base):
    class_: str = Field(alias="class")
    tags: list[str] = Field(default_factory=list)


class ToolsSpec(_Base):
    default_class: str = "unknown"
    classes: dict[str, ToolClassSpec] = Field(default_factory=dict)
    registry: dict[str, ToolRegistryEntry] = Field(default_factory=dict)


class PolicyDocument(_Base):
    schema_version: str = SCHEMA_VERSION
    kind: Literal["policy", "pack", "baseline"] = "policy"
    id: str
    name: str = ""
    description: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)
    settings: SettingsSpec | None = None
    tools: ToolsSpec | None = None
    rules: list[RuleSpec] = Field(default_factory=list)
    sequences: list[SequenceSpec] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check(self) -> PolicyDocument:
        valid_id(self.id)
        if self.schema_version not in SUPPORTED_SCHEMA_VERSIONS:
            raise ValueError(f"unsupported schema_version '{self.schema_version}'")
        return self


def redos_risk(pattern: str) -> bool:
    return bool(_REDOS_HEURISTIC.search(pattern))


def export_json_schema(field_registry: dict, operators: tuple[str, ...] = OPERATORS) -> dict:
    schema = PolicyDocument.model_json_schema()
    schema["x-schema-version"] = SCHEMA_VERSION
    schema["x-field-registry"] = field_registry
    schema["x-operators"] = list(operators)
    schema["x-max-condition-depth"] = MAX_CONDITION_DEPTH
    return schema
