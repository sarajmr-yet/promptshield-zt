
"""
Identifiants bancaires marocains : génération et validation.

RIB : 24 chiffres = banque (3) + ville (3) + compte (16) + clé (2).
IBAN marocain : MA + 2 chiffres de contrôle + RIB (28 caractères).
"""

import re


def rib_key(first22: str) -> str:
    if not isinstance(first22, str) or not re.fullmatch(r"\d{22}", first22):
        raise ValueError("Il faut exactement 22 chiffres")
    return f"{97 - (int(first22) * 100) % 97:02d}"


def make_rib(bank: str, city: str, account: str) -> str:
    base = f"{bank:0>3}{city:0>3}{account:0>16}"
    return base + rib_key(base)


def is_valid_rib(rib: str) -> bool:
    if not isinstance(rib, str):
        return False

    digits = re.sub(r"\s", "", rib)

    if not re.fullmatch(r"\d{24}", digits):
        return False

    return rib_key(digits[:22]) == digits[22:]


def _iban_number(text: str) -> int:
    if not isinstance(text, str) or not re.fullmatch(r"[A-Z0-9]+", text):
        raise ValueError("IBAN invalide : caractères non autorisés")

    converted = "".join(str(int(char, 36)) for char in text)
    return int(converted)

def make_iban(rib: str) -> str:
    if not is_valid_rib(rib):
        raise ValueError("RIB invalide")

    normalized_rib = re.sub(r"\s", "", rib)
    check = 98 - _iban_number(normalized_rib + "MA00") % 97
    return f"MA{check:02d}{normalized_rib}"


def is_valid_iban(iban: str) -> bool:
    if not isinstance(iban, str):
        return False

    normalized = re.sub(r"\s", "", iban).upper()

    if not re.fullmatch(r"MA\d{26}", normalized):
        return False

    rearranged = normalized[4:] + normalized[:4]
    converted = "".join(str(int(char, 36)) for char in rearranged)

    return int(converted) % 97 == 1
