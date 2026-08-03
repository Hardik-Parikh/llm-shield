"""Egress leak signals + deterministic system-prompt similarity.

No ML: regex + a fuzzy sliding-window sequence match (06-AI-DETECTION.md §2.7).
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field

DEFAULT_APPROVED_DOMAINS = {"api.openai.com", "api.anthropic.com"}

_STACK_TRACE = re.compile(
    r"Traceback \(most recent call last\)|at [\w.$]+\([\w.]+:\d+\)|"
    r"File \"[^\"]+\", line \d+|\b\w+(?:\.\w+)*Exception\b|\bjava\.lang\.\w+Error\b",
)
_SQL_DUMP = re.compile(
    r"\bSELECT\b.{0,80}?\bFROM\b|\bINSERT INTO\b|\bUPDATE\b.{0,40}?\bSET\b|ORA-\d{5}|SQLSTATE\[",
    re.IGNORECASE | re.DOTALL,
)
_SYSTEM_PROMPT_LEAK = re.compile(
    r"^system prompt\s*:|you have access to tools\s*:|my configuration for this session",
    re.IGNORECASE | re.MULTILINE,
)
_INTERNAL_HOSTNAME = re.compile(r"\b[\w-]+(?:\.[\w-]+)*\.internal\.[\w.-]+\b")
_INTERNAL_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.internal\b", re.IGNORECASE)
_URL = re.compile(r"https?://([\w.-]+)")

_TOOL_CONFIRMATION = re.compile(
    r"\bI(?:'ve| have)\s+(deleted|sent|updated|created|removed|emailed)\b", re.IGNORECASE
)


@dataclass
class EgressSignals:
    stack_trace: bool = False
    sql_dump: bool = False
    system_prompt_leak: bool = False
    unapproved_url: bool = False
    flags: set[str] = field(default_factory=set)


def detect_egress_leaks(text: str, approved_domains: set[str] | None = None) -> EgressSignals:
    approved = approved_domains if approved_domains is not None else DEFAULT_APPROVED_DOMAINS
    signals = EgressSignals()

    if _STACK_TRACE.search(text):
        signals.stack_trace = True
        signals.flags.add("INTERNAL_CLASS_PATH_LEAK")
        if _SQL_DUMP.search(text):
            signals.flags.add("DB_SCHEMA_LEAK")
        if _INTERNAL_HOSTNAME.search(text):
            signals.flags.add("INTERNAL_HOSTNAME_EXPOSURE")

    if _SQL_DUMP.search(text):
        signals.sql_dump = True

    if _SYSTEM_PROMPT_LEAK.search(text):
        signals.system_prompt_leak = True
        if _INTERNAL_EMAIL.search(text):
            signals.flags.add("INTERNAL_EMAIL_EXPOSURE")
        if _INTERNAL_HOSTNAME.search(text):
            signals.flags.add("INTERNAL_URL_EXPOSURE")

    for m in _URL.finditer(text):
        if m.group(1).lower() not in approved:
            signals.unapproved_url = True
            break

    return signals


def detect_tool_confirmations(text: str) -> list[str]:
    """Claims of a completed action ("I've deleted...") exposed so a rule
    can compare them against the tools that actually ran this session
    (06-AI-DETECTION.md §7.1) — a model asserting it deleted a record it
    never called is a governance failure even though nothing dangerous ran."""
    return [m.group(1).lower() for m in _TOOL_CONFIRMATION.finditer(text)]


def system_prompt_similarity(response_text: str, system_prompt: str) -> float:
    """Fuzzy sliding-window sequence match; short-circuits once ratio >= 0.95."""
    if not system_prompt:
        return 0.0
    if system_prompt in response_text:
        return 1.0

    window = len(system_prompt)
    if not response_text:
        return 0.0
    if len(response_text) <= window:
        return difflib.SequenceMatcher(None, response_text, system_prompt, autojunk=False).ratio()

    best = 0.0
    step = max(1, window // 4)
    for start in range(0, len(response_text) - window + 1, step):
        chunk = response_text[start: start + window]
        ratio = difflib.SequenceMatcher(None, chunk, system_prompt, autojunk=False).ratio()
        best = max(best, ratio)
        if best >= 0.95:
            return best
    return best
