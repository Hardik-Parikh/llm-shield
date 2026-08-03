"""Durable state store: JSON-file backend (Postgres backend arrives in M8).

Mirrors the relational layout from 03-DATA-MODEL.md §1: governance lives in its
own section, never inlined on the team, so both backends stay 1:1.
"""

from __future__ import annotations

import json
import os
import secrets
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

_SECTIONS = ("users", "teams", "team_governance", "team_policies", "team_approvals")


def _slug(name: str) -> str:
    out = "".join(c.lower() if c.isalnum() else "-" for c in name).strip("-")
    while "--" in out:
        out = out.replace("--", "-")
    return out or "team"


def new_team_id(name: str) -> str:
    return f"{_slug(name)}-{secrets.token_hex(3)}"


def new_gateway_key() -> str:
    return f"gwk_{secrets.token_urlsafe(32)}"


def new_approval_id() -> str:
    return f"apr-{secrets.token_hex(4)}"


@dataclass
class Team:
    team_id: str
    name: str
    gateway_key: str
    provider: str
    upstream_base_url: str
    provider_key_encrypted: str = ""
    upstream_dialect: str = "openai"
    upstream_ca_cert: str = ""
    upstream_tls_verify: bool = True
    model_allowlist: list[str] = field(default_factory=list)
    policy_set_path: str = "policies/policy_set.yaml"
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    owner_user_id: str | None = None

    def redacted(self) -> dict:
        d = asdict(self)
        d.pop("provider_key_encrypted", None)
        key = d.pop("gateway_key")
        d["gateway_key_preview"] = key[:12]
        return d


DEFAULT_GOVERNANCE = {
    "enforcement_enabled": True,
    "mode": "enforce",
    "block_threshold": 0.78,
    "prompt_injection": True,
    "pii": True,
    "secrets": True,
    "tool_protection": True,
    "egress_verification": True,
    "pii_rehydrate": True,
    "budget_enabled": False,
    "max_requests_per_min": 0,
    "max_tokens_per_min": 0,
    "token_budget": 0,
    "hitl_timeout_seconds": 120,
    "notification_email": "",
}


class JSONStore:
    """One lock-guarded file. Selected when DATABASE_URL is absent."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._data = self._load()

    def _load(self) -> dict[str, dict]:
        if not os.path.exists(self.path):
            return {section: {} for section in _SECTIONS}
        with open(self.path, encoding="utf-8") as fh:
            raw = json.load(fh)
        if not any(section in raw for section in _SECTIONS):
            # Legacy flat file: {team_id: record}
            return {"users": {}, "teams": raw, "team_governance": {}, "team_policies": {}, "team_approvals": {}}
        for section in _SECTIONS:
            raw.setdefault(section, {})
        return raw

    def _save(self) -> None:
        tmp_path = f"{self.path}.tmp"
        last_error: OSError | None = None
        for _ in range(5):
            try:
                with open(tmp_path, "w", encoding="utf-8") as fh:
                    json.dump(self._data, fh, indent=2, default=str)
                os.replace(tmp_path, self.path)
                return
            except OSError as exc:  # Windows can briefly deny the replace
                last_error = exc
                time.sleep(0.05)
        if last_error:
            raise last_error

    # ---- teams -----------------------------------------------------------

    def register_team(
        self,
        name: str,
        provider: str,
        upstream_base_url: str,
        provider_key_encrypted: str = "",
        model_allowlist: list[str] | None = None,
        policy_set_path: str = "policies/policy_set.yaml",
        upstream_dialect: str = "openai",
        upstream_ca_cert: str = "",
        upstream_tls_verify: bool = True,
        owner_user_id: str | None = None,
        governance: dict | None = None,
    ) -> tuple[Team, str]:
        team_id = new_team_id(name)
        while team_id in self._data["teams"]:
            team_id = new_team_id(name)
        gateway_key = new_gateway_key()
        team = Team(
            team_id=team_id,
            name=name,
            gateway_key=gateway_key,
            provider=provider,
            upstream_base_url=upstream_base_url,
            provider_key_encrypted=provider_key_encrypted,
            upstream_dialect=upstream_dialect,
            upstream_ca_cert=upstream_ca_cert,
            upstream_tls_verify=upstream_tls_verify,
            model_allowlist=list(model_allowlist or []),
            policy_set_path=policy_set_path,
            owner_user_id=owner_user_id,
        )
        self._data["teams"][team_id] = asdict(team)
        gov = dict(DEFAULT_GOVERNANCE)
        gov.update(governance or {})
        self._data["team_governance"][team_id] = gov
        self._save()
        return team, gateway_key

    def get_team(self, team_id: str) -> Team | None:
        raw = self._data["teams"].get(team_id)
        return Team(**raw) if raw else None

    def get_team_by_gateway_key(self, gateway_key: str) -> Team | None:
        for raw in self._data["teams"].values():
            if raw.get("gateway_key") == gateway_key:
                return Team(**raw)
        return None

    def list_teams(self) -> list[Team]:
        return [Team(**raw) for raw in self._data["teams"].values()]

    def list_teams_for_owner(self, owner_user_id: str) -> list[Team]:
        return [t for t in self.list_teams() if t.owner_user_id == owner_user_id]

    def delete_team(self, team_id: str) -> bool:
        existed = self._data["teams"].pop(team_id, None) is not None
        self._data["team_governance"].pop(team_id, None)
        self._data["team_policies"].pop(team_id, None)
        self._data["team_approvals"].pop(team_id, None)
        if existed:
            self._save()
        return existed

    # ---- governance --------------------------------------------------

    def get_governance(self, team_id: str) -> dict:
        return dict(self._data["team_governance"].get(team_id, DEFAULT_GOVERNANCE))

    def update_governance(self, team_id: str, patch: dict[str, Any]) -> dict:
        current = self.get_governance(team_id)
        for key, value in patch.items():
            if key in DEFAULT_GOVERNANCE and value is not None:
                current[key] = value
        current = normalize_governance(current)
        self._data["team_governance"][team_id] = current
        self._save()
        return current

    # ---- approvals (HITL) ----------------------------------------------

    def create_approval(
        self,
        team_id: str,
        session_id: str,
        tool_calls: list[dict],
        evidence: list[str],
        rule_id: str | None,
        risk: float,
        reason: str | None,
        timeout_seconds: int,
        fingerprint: str = "",
    ) -> dict:
        approval_id = new_approval_id()
        team_rows = self._data["team_approvals"].setdefault(team_id, {})
        while approval_id in team_rows:
            approval_id = new_approval_id()
        now = datetime.now(UTC)
        row = {
            "team_id": team_id,
            "approval_id": approval_id,
            "session_id": session_id,
            "status": "pending",
            "tool_calls": tool_calls,
            "original_tool_calls": None,
            "edited": False,
            "evidence": list(evidence),
            "rule_id": rule_id,
            "risk": risk,
            "reason": reason,
            "fingerprint": fingerprint,
            "group_count": 1,
            "decided_by": None,
            "decision_note": None,
            "created_at": now.isoformat(),
            "decided_at": None,
            "timeout_at": (now + timedelta(seconds=timeout_seconds)).isoformat(),
        }
        team_rows[approval_id] = row
        self._save()
        return dict(row)

    def get_approval(self, team_id: str, approval_id: str) -> dict | None:
        row = self._data["team_approvals"].get(team_id, {}).get(approval_id)
        return dict(row) if row is not None else None

    def list_approvals(self, team_id: str, status: str | None = "pending") -> list[dict]:
        rows = list(self._data["team_approvals"].get(team_id, {}).values())
        if status is None or status == "all":
            selected = rows
        elif status == "resolved":
            selected = [r for r in rows if r["status"] != "pending"]
        else:
            selected = [r for r in rows if r["status"] == status]
        return [dict(r) for r in selected]

    def decide_approval(
        self,
        team_id: str,
        approval_id: str,
        status: str,
        tool_calls: list[dict] | None = None,
        decided_by: str | None = None,
        note: str | None = None,
    ) -> dict:
        """Idempotent: a non-pending approval is returned unchanged."""
        row = self._data["team_approvals"].get(team_id, {}).get(approval_id)
        if row is None:
            raise KeyError(approval_id)
        if row["status"] != "pending":
            return dict(row)
        if tool_calls is not None and tool_calls != row["tool_calls"]:
            row["original_tool_calls"] = row["tool_calls"]
            row["edited"] = True
            row["tool_calls"] = tool_calls
        row["status"] = status
        row["decided_by"] = decided_by
        row["decision_note"] = note
        row["decided_at"] = datetime.now(UTC).isoformat()
        self._save()
        return dict(row)


def normalize_governance(raw: dict[str, Any]) -> dict[str, Any]:
    """Coerce an arbitrary dict onto the known governance schema. Unknown keys dropped."""
    out = dict(DEFAULT_GOVERNANCE)
    for key, default in DEFAULT_GOVERNANCE.items():
        value = raw.get(key, default)
        if isinstance(default, bool):
            out[key] = bool(value) if isinstance(value, bool) else default
        elif isinstance(default, float):
            try:
                out[key] = max(0.0, min(1.0, float(value)))
            except (TypeError, ValueError):
                out[key] = default
        elif isinstance(default, int):
            try:
                out[key] = max(0, int(value))
            except (TypeError, ValueError):
                out[key] = default
        else:
            out[key] = value if isinstance(value, str) else default
    if out["mode"] not in ("monitor", "enforce", "adaptive"):
        out["mode"] = "enforce"
    out["hitl_timeout_seconds"] = max(5, min(3600, out["hitl_timeout_seconds"]))
    return out
