from llmshield.engine.detection import checksums as ck

# ---- Luhn (payment cards) ------------------------------------------------


def test_luhn_known_good_test_visa():
    assert ck.luhn_check("4111111111111111") is True


def test_luhn_known_bad():
    assert ck.luhn_check("4111111111111112") is False


def test_luhn_rejects_non_digits():
    assert ck.luhn_check("41111111abcd1111") is False


# ---- SSN structural validity ----------------------------------------------


def test_ssn_valid_structure():
    assert ck.ssn_valid("123456789") is True


def test_ssn_rejects_area_000_and_666_and_900_plus():
    assert ck.ssn_valid("000123456") is False
    assert ck.ssn_valid("666123456") is False
    assert ck.ssn_valid("987654321") is False  # area 987 >= 900


def test_ssn_rejects_group_00_and_serial_0000():
    assert ck.ssn_valid("123006789") is False
    assert ck.ssn_valid("123450000") is False


# ---- Verhoeff (Aadhaar) ----------------------------------------------------

_VERHOEFF_D = ck._VERHOEFF_D
_VERHOEFF_P = ck._VERHOEFF_P
_VERHOEFF_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def _independent_verhoeff_check_digit(payload_digits: str) -> str:
    """Standard Verhoeff check-digit generation, written independently of
    checksums.verhoeff_check, to avoid a circular test."""
    c = 0
    for i, ch in enumerate(reversed(payload_digits), start=1):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


def test_verhoeff_known_good_generated_vector():
    payload = "23412341234"  # 11 digits
    check_digit = _independent_verhoeff_check_digit(payload)
    full = payload + check_digit
    assert len(full) == 12
    assert ck.verhoeff_check(full) is True


def test_verhoeff_single_digit_tamper_is_detected():
    payload = "23412341234"
    check_digit = _independent_verhoeff_check_digit(payload)
    full = payload + check_digit
    tampered = full[:-1] + str((int(full[-1]) + 1) % 10)
    assert ck.verhoeff_check(tampered) is False


def test_verhoeff_rejects_wrong_length():
    assert ck.verhoeff_check("123456789") is False


# ---- IBAN mod-97 ------------------------------------------------------------


def test_iban_known_good_wikipedia_example():
    assert ck.iban_check("GB82 WEST 12345698765432") is True


def test_iban_known_bad_tampered_digit():
    assert ck.iban_check("GB82 WEST 12345698765433") is False


# ---- ABA routing ------------------------------------------------------------


def test_aba_known_good_chase_routing_number():
    assert ck.aba_check("021000021") is True


def test_aba_known_bad():
    assert ck.aba_check("021000022") is False


# ---- NPI (Luhn variant with 80840 prefix) -----------------------------------


def _independent_npi_check_digit(nine_digits: str) -> str:
    payload = "80840" + nine_digits
    total = 0
    for i, ch in enumerate(reversed(payload)):
        d = int(ch)
        if i % 2 == 0:  # the check digit will land at position 0 from the right
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - (total % 10)) % 10)


def test_npi_known_good_generated_vector():
    nine_digits = "123456789"
    check_digit = _independent_npi_check_digit(nine_digits)
    full = nine_digits + check_digit
    assert ck.npi_check(full) is True


def test_npi_single_digit_tamper_is_detected():
    nine_digits = "123456789"
    check_digit = _independent_npi_check_digit(nine_digits)
    full = nine_digits + check_digit
    tampered = full[:-1] + str((int(full[-1]) + 1) % 10)
    assert ck.npi_check(tampered) is False


# ---- GSTIN mod-36 ------------------------------------------------------------


def _independent_gstin_check_digit(first_14: str) -> str:
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    total = 0
    for i, ch in enumerate(first_14):
        code = alphabet.index(ch)
        factor = 2 if i % 2 == 1 else 1
        product = code * factor
        total += product // 36 + product % 36
    return alphabet[(36 - (total % 36)) % 36]


def test_gstin_known_good_generated_vector():
    first_14 = "27AAPFU0939F1Z"
    check_char = _independent_gstin_check_digit(first_14)
    full = first_14 + check_char
    assert ck.gstin_check(full) is True


def test_gstin_single_char_tamper_is_detected():
    first_14 = "27AAPFU0939F1Z"
    check_char = _independent_gstin_check_digit(first_14)
    full = first_14 + check_char
    tampered = full[:-1] + ("0" if check_char != "0" else "1")
    assert ck.gstin_check(tampered) is False


def test_gstin_rejects_wrong_length():
    assert ck.gstin_check("27AAPFU0939F1Z") is False
