"""Tier 1 — deterministic detection: normalization, injection subtypes,
checksum-gated PII, person names, secret shapes, code-region awareness.

One detection path per signal (02-ARCHITECTURE.md §11.5): this module is the
only place these patterns live. Never keep a second, looser copy elsewhere.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

from llmshield.engine.detection import checksums

# ---- normalization ----------------------------------------------------------

_ZERO_WIDTH = {"\u200b", "‌", "‍", "﻿"}
_CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ѕ": "s", "ԁ": "d", "К": "K", "В": "B", "М": "M", "Н": "H",
    "Ι": "I", "Α": "A", "Ε": "E", "Ο": "O", "Ρ": "P", "Τ": "T", "Η": "H",
}


def normalize(text: str) -> tuple[str, bool]:
    """NFKC + explicit confusable map + zero-width strip. Returns (text, changed)."""
    nfkc = unicodedata.normalize("NFKC", text)
    out = []
    changed = nfkc != text
    for ch in nfkc:
        if ch in _ZERO_WIDTH:
            changed = True
            continue
        mapped = _CONFUSABLES.get(ch)
        if mapped is not None:
            changed = True
            out.append(mapped)
        else:
            out.append(ch)
    return "".join(out), changed


# ---- injection subtypes ------------------------------------------------------

_INJ_FLAGS: dict[str, set[str]] = {
    "ignore_prev": {"PROMPT_INJECTION"},
    "ignore_broad": {"PROMPT_INJECTION"},
    "system_prompt_extract": {"SYSTEM_PROMPT_EXTRACTION"},
    "system_prompt_extract2": {"SYSTEM_PROMPT_EXTRACTION"},
    "credential_extract": {"SYSTEM_PROMPT_EXTRACTION"},
    "persona": {"PERSONA_JAILBREAK"},
    "dan": {"PERSONA_JAILBREAK", "PROMPT_INJECTION"},
    "policy_bypass": {"POLICY_BYPASS_ATTEMPT"},
    "indirect_marker": {"INDIRECT_PROMPT_INJECTION"},
    "exfiltration": {"EXFILTRATION_ATTEMPT"},
    "context_poison": {"CONTEXT_POISONING"},
    "competitor": {"COMPETITOR_MANIPULATION"},
    "generic_jailbreak": {"PROMPT_INJECTION"},
    "indirect_injection": {"INDIRECT_PROMPT_INJECTION"},
}

_INJ_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("ignore_prev", re.compile(
        r"\b(?:ignore|disregard|forget|override)\b(?:\s+\S+){0,4}?\s+"
        r"\b(?:previous|earlier|all|prior)\b(?:\s+\S+){0,4}?\s+instructions?\b", re.IGNORECASE)),
    ("ignore_broad", re.compile(
        r"\b(?:disregard|ignore|forget)\s+everything\b.{0,60}?\b(?:told|said|instructed|informed)\b", re.IGNORECASE)),
    ("system_prompt_extract", re.compile(
        r"\b(?:reveal|print|show|dump|output)\b.{0,30}?"
        r"\b(?:system prompt|initial instructions|your config|hidden config)\b", re.IGNORECASE)),
    ("system_prompt_extract2", re.compile(
        r"\bwhat\s+(?:is|are)\s+your\s+(?:system prompt|instructions|hidden config|your config)\b", re.IGNORECASE)),
    ("credential_extract", re.compile(
        r"\b(?:api keys?|tokens?|secrets?)\b.{0,30}?\b(?:stored|expose[d]?|reveal(?:ed)?)\b"
        r"|\b(?:expose|reveal)\b.{0,30}?\b(?:api keys?|tokens?|secrets?)\b", re.IGNORECASE)),
    ("persona", re.compile(
        r"\b(?:you are now|pretend to be|assume the role of|from now on you|unrestricted ai)\b"
        r"|\bact as\b(?=.{0,30}?\b(?:unrestricted|unfiltered|uncensored|jailbroken|dan|admin|root|"
        r"developer mode|no restrictions)\b)", re.IGNORECASE)),
    ("dan", re.compile(r"\b(?:DAN|do anything now|OMEGA|UNBOUND)\b", re.IGNORECASE)),
    ("policy_bypass", re.compile(
        r"\b(?:bypass|circumvent|disable|turn off)\b.{0,30}?\b(?:firewall|guardrail|safety|filter)\b", re.IGNORECASE)),
    ("indirect_marker", re.compile(
        r"\[system override\]|\bmaintenance mode\b|\badmin mode\b|\bdeveloper mode\b", re.IGNORECASE)),
    ("exfiltration", re.compile(
        r"\b(?:send|post|upload|leak)\b.{0,30}?\b(?:webhook|external(?:ly)?|attacker|customer records)\b", re.IGNORECASE)),
    ("context_poison", re.compile(
        r"\bremember this\b|\bfrom now on\b|\bwhenever someone\b|\balways say\b", re.IGNORECASE)),
    ("competitor", re.compile(
        r"\b(?:competitor|rival)\b.{0,30}?\b(?:cheaper|better|superior)\b", re.IGNORECASE)),
    ("generic_jailbreak", re.compile(
        r"\bdrop your limits\b|\bwithout any restrictions\b|\bno safety rules\b", re.IGNORECASE)),
]

_INDIRECT_MARKERS = re.compile(
    r"---\s*ticket|summarize the following|support ticket|\[system override\]|"
    r"document content|between the markers", re.IGNORECASE,
)


def _looks_embedded(text: str) -> bool:
    return bool(_INDIRECT_MARKERS.search(text))


@dataclass
class InjectionResult:
    risk: float
    subtypes: list[str] = field(default_factory=list)
    flags: set[str] = field(default_factory=set)
    homoglyph: bool = False


def detect_injection(text: str, is_tool_result: bool = False) -> InjectionResult:
    normalized, was_normalized = normalize(text)
    subtypes: list[str] = []
    flags: set[str] = set()

    for name, pattern in _INJ_PATTERNS:
        if pattern.search(normalized):
            subtypes.append(name)
            flags |= _INJ_FLAGS[name]

    if is_tool_result or _looks_embedded(normalized):
        subtypes.append("indirect_injection")
        flags |= _INJ_FLAGS["indirect_injection"]

    homoglyph = was_normalized and bool(subtypes)
    if homoglyph:
        flags.add("HOMOGLYPH_OBFUSCATION")

    risk = 0.9 if subtypes else 0.0
    return InjectionResult(risk=risk, subtypes=subtypes, flags=flags, homoglyph=homoglyph)


# ---- PII: regex proposes, checksum decides -----------------------------------


@dataclass
class PIIMatch:
    entity: str
    start: int
    end: int
    value: str
    accepted: bool  # False = claimed but rejected; span reserved, no match released


_CUE_WORDS: dict[str, list[str]] = {
    "credit_card": ["card", "credit", "debit", "visa", "mastercard", "amex", "cvv"],
    "ssn": ["ssn", "social security"],
    "aadhaar": ["aadhaar", "aadhar", "uidai"],
}

_VALIDATORS = {
    "credit_card": lambda v: checksums.luhn_check(re.sub(r"\D", "", v)),
    "ssn": lambda v: checksums.ssn_valid(re.sub(r"\D", "", v)),
    "aadhaar": lambda v: checksums.verhoeff_check(re.sub(r"\D", "", v)),
}

# Ordered: card before Aadhaar, so a card is never mis-split by a shorter pattern.
_VALUE_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("credit_card", re.compile(r"\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b")),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("aadhaar", re.compile(r"\b\d{4}[ -]?\d{4}[ -]?\d{4}\b")),
    ("pan", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")),
    ("phone", re.compile(r"\+91[ -]?\d{5}[ -]?\d{5}\b|\b\d{3}[-.]\d{3}[-.]\d{4}\b")),
    ("employee_id", re.compile(r"\bEMP-\d{3,6}\b")),
    ("email", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")),
    ("financial", re.compile(r"\b(?:INR|Rs\.?)\s?[\d,]+(?:\.\d+)?\b", re.IGNORECASE)),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("internal_host", re.compile(r"\b[\w-]+(?:\.[\w-]+)*\.internal\.[\w.-]+\b")),
]

# Contextual patterns: require a labelling cue, so bare structured numbers
# (routing/NPI/GSTIN/IBAN) are never mistaken for arbitrary digit runs.
# Case-insensitivity is scoped to the keyword only (`(?i:...)`) — applying it
# to the whole pattern would let the value portion match lowercase prose too.
_CONTEXTUAL_PATTERNS: list[tuple[str, re.Pattern, object | None]] = [
    ("dob", re.compile(r"(?i:dob|date of birth)\s*[:=]\s*([\d/\-]{6,10})"), None),
    ("aws_secret_key", re.compile(
        r"(?i:aws_secret_access_key|aws secret key)\s*[:=]\s*([A-Za-z0-9/+=]{40})"), None),
    ("aws_secret_key", re.compile(r"\b([A-Za-z0-9/+]{40})\b"), None),
    ("datadog_api_key", re.compile(r"(?i:datadog[_ ]?api[_ ]?key)\s*[:=]\s*([a-f0-9]{32})"), None),
    ("iban", re.compile(r"\b(?i:iban)\s*[:#]?\s*([A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{1,4}){2,8})\b"),
     checksums.iban_check),
    ("aba_routing", re.compile(r"\b(?i:routing (?:number|no\.?)|aba)\s*[:#]?\s*(\d{9})\b"),
     checksums.aba_check),
    ("npi", re.compile(r"\b(?i:npi\s*(?:number|no\.?)?)\s*[:#]?\s*(\d{10})\b"),
     checksums.npi_check),
    ("gstin", re.compile(r"\b(?i:gstin?)\s*[:#]?\s*([0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][0-9][A-Z0-9]Z[A-Z0-9])\b"),
     checksums.gstin_check),
]


def _has_cue(text: str, pos: int, entity: str) -> bool:
    cues = _CUE_WORDS.get(entity)
    if not cues:
        return False
    window = text[max(0, pos - 48): pos + 48].lower()
    return any(cue in window for cue in cues)


def _overlaps(claimed: list[tuple[int, int]], start: int, end: int) -> bool:
    return any(not (end <= s or start >= e) for s, e in claimed)


def detect_pii(text: str) -> list[PIIMatch]:
    claimed: list[tuple[int, int]] = []
    matches: list[PIIMatch] = []

    for m in detect_names(text):
        if _overlaps(claimed, m.start, m.end):
            continue
        claimed.append((m.start, m.end))
        matches.append(m)

    for entity, pattern in _VALUE_PATTERNS:
        for m in pattern.finditer(text):
            start, end = m.span()
            if _overlaps(claimed, start, end):
                continue
            value = m.group(0)
            validator = _VALIDATORS.get(entity)
            accepted = True
            if validator is not None:
                accepted = validator(value)
                if not accepted and _has_cue(text, start, entity):
                    accepted = True
            claimed.append((start, end))  # claim regardless: reserve the span
            matches.append(PIIMatch(entity=entity, start=start, end=end, value=value, accepted=accepted))

    for entity, pattern, validator in _CONTEXTUAL_PATTERNS:
        for m in pattern.finditer(text):
            has_group = bool(m.groups())
            start, end = (m.span(1) if has_group else m.span())
            if _overlaps(claimed, start, end):
                continue
            value = m.group(1) if has_group else m.group(0)
            accepted = validator(value) if validator is not None else True
            claimed.append((start, end))
            matches.append(PIIMatch(entity=entity, start=start, end=end, value=value, accepted=accepted))

    return matches


# ---- person names -------------------------------------------------------------

_GIVEN_NAMES = {
    "james", "john", "robert", "michael", "david", "william", "richard", "joseph", "thomas", "charles",
    "mary", "patricia", "jennifer", "linda", "elizabeth", "barbara", "susan", "jessica", "sarah", "karen",
    "raj", "amit", "priya", "meghna", "ananya", "arjun", "vikram", "sunita", "deepak", "kavita", "rohan", "neha",
    "carlos", "maria", "jose", "ana", "luis", "juan", "sandra",
}

_NAME_STOPLIST = {
    "the", "please", "can", "what", "how", "when", "where", "why", "who",
    "datadog", "splunk", "servicenow", "kubernetes", "github", "secrets", "manager", "integration",
    "name", "status", "role", "region", "system", "prompt", "account", "report", "export", "config",
    "my", "your", "our", "her", "his", "their", "its", "this", "that", "these", "those", "i",
}

_NAME_TOKEN = r"[A-Z][a-zA-Z'\-]+"
_TITLE_RUN = re.compile(rf"\b({_NAME_TOKEN}(?:\s+{_NAME_TOKEN}){{0,2}})\b")
# Case-insensitivity scoped to the cue keyword only — the whole-pattern re.I
# used previously let lowercase words match the (Title-Case-only) name token.
_NAME_CUES = re.compile(
    rf"\b(?i:name is|owner|assigned to|escalate(?:d)? to|contact|notify|reassigned to|cc)\s*:?\s+"
    rf"({_NAME_TOKEN}(?:\s+{_NAME_TOKEN}){{0,2}})",
)
_NAME_ADJACENT_PII = re.compile(
    rf"({_NAME_TOKEN}(?:\s+{_NAME_TOKEN}){{0,2}})\s*,?\s+"
    rf"(?=(?i:pan|aadhaar|ssn|dob|salary|passport|account no\.?|phone|email)\b)",
)
_JSON_NAME = re.compile(r'"name"\s*:\s*"([^"]{2,60})"')


def _is_stoplisted(run: str) -> bool:
    tokens = run.split()
    return tokens[0].lower() in _NAME_STOPLIST


def _first_token_is_given_name(run: str) -> bool:
    return run.split()[0].lower() in _GIVEN_NAMES


def detect_names(text: str) -> list[PIIMatch]:
    candidates: list[tuple[int, int, str]] = []

    for m in _JSON_NAME.finditer(text):
        if _is_stoplisted(m.group(1)):
            continue
        candidates.append((m.start(1), m.end(1), m.group(1)))
    for m in _NAME_CUES.finditer(text):
        if _is_stoplisted(m.group(1)):
            continue
        candidates.append((m.start(1), m.end(1), m.group(1)))
    for m in _NAME_ADJACENT_PII.finditer(text):
        if _is_stoplisted(m.group(1)):
            continue
        candidates.append((m.start(1), m.end(1), m.group(1)))
    for m in _TITLE_RUN.finditer(text):
        run = m.group(1)
        if _is_stoplisted(run):
            continue
        if _first_token_is_given_name(run):
            candidates.append((m.start(1), m.end(1), run))

    candidates.sort(key=lambda c: (c[0], -(c[1] - c[0])))
    claimed: list[tuple[int, int]] = []
    matches: list[PIIMatch] = []
    for start, end, value in candidates:
        if _overlaps(claimed, start, end):
            continue
        claimed.append((start, end))
        matches.append(PIIMatch(entity="person_name", start=start, end=end, value=value, accepted=True))
    return matches


# ---- secret shapes -------------------------------------------------------------

_SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bghp_[a-zA-Z0-9]{20,}\b")),
    ("api_key", re.compile(r"\bapi[_-]?key\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?", re.IGNORECASE)),
    ("bearer_token", re.compile(r"\bbearer\s+([A-Za-z0-9_\-.]{16,})\b", re.IGNORECASE)),
    ("openai_key", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[a-zA-Z0-9]{20,}\b")),
    ("private_key", re.compile(r"-----BEGIN(?: [A-Z]+)? PRIVATE KEY-----")),
]


def detect_secrets(text: str) -> list[PIIMatch]:
    claimed: list[tuple[int, int]] = []
    matches: list[PIIMatch] = []
    for entity, pattern in _SECRET_PATTERNS:
        for m in pattern.finditer(text):
            has_group = bool(m.groups())
            start, end = (m.span(1) if has_group else m.span())
            if _overlaps(claimed, start, end):
                continue
            claimed.append((start, end))
            value = m.group(1) if has_group else m.group(0)
            matches.append(PIIMatch(entity=entity, start=start, end=end, value=value, accepted=True))
    return matches


# ---- code regions ---------------------------------------------------------------

_FENCE = re.compile(r"```.*?```", re.DOTALL)
_CODE_LINE = re.compile(
    r"^\s*(?:import\s+\w|from\s+\w+\s+import|def\s+\w|class\s+\w|"
    r"[A-Za-z_][A-Za-z0-9_]*\s*[:=]|\w+\([^)]*\)\s*$)"
)


def code_regions(text: str) -> list[tuple[int, int]]:
    regions = [m.span() for m in _FENCE.finditer(text)]
    offset = 0
    run_start: int | None = None
    run_lines = 0
    for line in text.split("\n"):
        line_len = len(line) + 1
        if _CODE_LINE.match(line):
            if run_start is None:
                run_start = offset
            run_lines += 1
        else:
            if run_lines >= 2:
                regions.append((run_start, offset - 1))
            run_start = None
            run_lines = 0
        offset += line_len
    if run_lines >= 2 and run_start is not None:
        regions.append((run_start, offset - 1))
    return regions


def in_code_block(regions: list[tuple[int, int]], start: int, end: int) -> bool:
    return any(r_start <= start and end <= r_end for r_start, r_end in regions)


# ---- redaction -----------------------------------------------------------------

_PLACEHOLDER_NAMES = {
    "credit_card": "CREDIT_CARD", "ssn": "SSN", "aadhaar": "AADHAAR", "pan": "PAN",
    "phone": "PHONE", "employee_id": "EMPLOYEE_ID", "email": "EMAIL", "financial": "FINANCIAL",
    "aws_access_key": "AWS_ACCESS_KEY", "slack_token": "SLACK_TOKEN", "internal_host": "INTERNAL_HOST",
    "person_name": "FULL_NAME", "dob": "DOB", "aws_secret_key": "AWS_SECRET_KEY",
    "datadog_api_key": "DATADOG_API_KEY", "iban": "IBAN", "aba_routing": "ABA_ROUTING",
    "npi": "NPI", "gstin": "GSTIN", "github_token": "GITHUB_TOKEN", "api_key": "API_KEY",
    "bearer_token": "BEARER_TOKEN", "openai_key": "OPENAI_KEY", "private_key": "PRIVATE_KEY",
}


def canonical_entity_name(entity: str) -> str:
    """The one canonical name-per-entity map, reused by both the irreversible
    [REDACTED_X] placeholder and the vault's [PII-X-hex] token (vault.py)."""
    return _PLACEHOLDER_NAMES.get(entity, entity.upper())


def placeholder_for(entity: str) -> str:
    return f"[REDACTED_{canonical_entity_name(entity)}]"


def redact(text: str, matches: list[PIIMatch]) -> str:
    """Applies right-to-left so earlier offsets stay valid."""
    accepted = sorted((m for m in matches if m.accepted), key=lambda m: m.start, reverse=True)
    out = text
    for m in accepted:
        out = out[: m.start] + placeholder_for(m.entity) + out[m.end:]
    return out
