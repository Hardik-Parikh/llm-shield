"""Pure-arithmetic checksum validators. No dependencies, microsecond cost.

These decide what a regex only proposes ("checksum confirms, cue rescues" —
06-AI-DETECTION.md §2.3). Each function is total: never raises, returns False
on malformed input.
"""

from __future__ import annotations

_GSTIN_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def luhn_check(digits: str) -> bool:
    if not digits or not digits.isdigit() or len(digits) < 12:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def ssn_valid(digits: str) -> bool:
    """Structural validity only (invalid area/group/serial ranges rejected)."""
    if not digits or not digits.isdigit() or len(digits) != 9:
        return False
    area, group, serial = digits[:3], digits[3:5], digits[5:]
    if area == "000" or area == "666" or int(area) >= 900:
        return False
    if group == "00":
        return False
    return serial != "0000"


_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def verhoeff_check(digits: str) -> bool:
    """Aadhaar (12-digit)."""
    if not digits or not digits.isdigit() or len(digits) != 12:
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def iban_check(value: str) -> bool:
    value = value.replace(" ", "").upper()
    if len(value) < 15 or len(value) > 34:
        return False
    if not value[:2].isalpha() or not value[2:4].isdigit():
        return False
    rearranged = value[4:] + value[:4]
    if not all(c.isalnum() for c in rearranged):
        return False
    numeric = "".join(str(int(c, 36)) for c in rearranged)
    return int(numeric) % 97 == 1


def aba_check(digits: str) -> bool:
    """US routing number, mod-10 weighted [3,7,1,3,7,1,3,7,1]."""
    if not digits or not digits.isdigit() or len(digits) != 9:
        return False
    weights = [3, 7, 1, 3, 7, 1, 3, 7, 1]
    total = sum(int(d) * w for d, w in zip(digits, weights))
    return total % 10 == 0


def npi_check(digits: str) -> bool:
    """US healthcare provider id: Luhn over a fixed '80840' prefix."""
    if not digits or not digits.isdigit() or len(digits) != 10:
        return False
    return luhn_check("80840" + digits)


def gstin_check(value: str) -> bool:
    """Indian GST identifier, mod-36 weighted checksum over the first 14 chars."""
    value = value.upper()
    if len(value) != 15:
        return False
    total = 0
    for i, ch in enumerate(value[:14]):
        if ch not in _GSTIN_ALPHABET:
            return False
        code = _GSTIN_ALPHABET.index(ch)
        factor = 2 if i % 2 == 1 else 1
        product = code * factor
        total += product // 36 + product % 36
    checksum = (36 - (total % 36)) % 36
    return value[14] in _GSTIN_ALPHABET and _GSTIN_ALPHABET[checksum] == value[14]
