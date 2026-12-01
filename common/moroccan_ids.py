"""
Identifiants bancaires marocains : génération et validation.

- RIB : 24 chiffres = banque (3) + ville (3) + compte (16) + clé (2)
  clé = 97 - ((22 premiers chiffres * 100) mod 97)
- IBAN : "MA" + 2 chiffres de contrôle + RIB (28 caractères), norme ISO 13616.

Ces fonctions servent au jeu de données (étape 1) et au filtre de sortie (plus tard).
"""


def rib_key(first22: str) -> str:
    if len(first22) != 22 or not first22.isdigit():
        raise ValueError("Il faut exactement 22 chiffres")
    return f"{97 - (int(first22) * 100) % 97:02d}"


def make_rib(bank: str, city: str, account: str) -> str:
    base = f"{bank:0>3}{city:0>3}{account:0>16}"
    return base + rib_key(base)


def is_valid_rib(rib: str) -> bool:
    digits = rib.replace(" ", "")
    return len(digits) == 24 and digits.isdigit() and rib_key(digits[:22]) == digits[22:]


def _iban_number(text: str) -> int:
    return int("".join(str(int(c, 36)) for c in text))


def make_iban(rib: str) -> str:
    check = 98 - _iban_number(rib + "MA00") % 97
    return f"MA{check:02d}{rib}"


def is_valid_iban(iban: str) -> bool:
    iban = iban.replace(" ", "").upper()
    return len(iban) == 28 and iban.startswith("MA") and _iban_number(iban[4:] + iban[:4]) % 97 == 1
