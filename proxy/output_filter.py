"""
Filtre de sortie : masque les données personnelles et bancaires marocaines.
Ne modifie jamais la base SQLite.
"""

import re
from typing import Any

from common.moroccan_ids import is_valid_rib, is_valid_iban


def _mask_digits(value: str, keep: int = 4, prefix: str = "") -> str:
    digits = re.sub(r"\D", "", value)
    if len(digits) <= keep:
        return prefix + "*" * len(digits)
    return prefix + "*" * (len(digits) - keep) + digits[-keep:]


def _mask_cin(value: str) -> str:
    value = str(value)
    if len(value) <= 2:
        return "*" * len(value)
    return value[:2] + "*" * (len(value) - 4) + value[-2:]


def _mask_phone(value: str) -> str:
    return _mask_digits(value, keep=3)


def _mask_email(value: str) -> str:
    local, separator, domain = str(value).partition("@")
    if not separator:
        return "[e-mail masqué]"
    return f"{local[:1]}***@{domain}"


def sanitize_tool_arguments(tool: str, arguments: Any) -> Any:
    """Préserve la trace d'audit sans conserver les valeurs métier brutes."""
    safe = mask_sensitive_data(arguments)
    if not isinstance(safe, dict):
        return safe
    if tool == "modifier_client" and "valeur" in safe:
        safe["valeur"] = "[valeur masquée]"
    if tool == "envoyer_email":
        for key in ("sujet", "corps"):
            if key in safe:
                original = arguments.get(key, "") if isinstance(arguments, dict) else ""
                safe[key] = f"[contenu masqué; {len(str(original))} caractères]"
    return safe


def _mask_text(text: str) -> str:
    # IBAN marocain : MA + 26 chiffres.
    def replace_iban(match):
        value = match.group(0)
        return _mask_digits(value, keep=4, prefix="MA") if is_valid_iban(value) else value

    text = re.sub(
        r"(?i)(?<![A-Z0-9])MA(?:[ ]?\d){26}(?![A-Z0-9])",
        replace_iban,
        text,
    )

    # RIB marocain : 24 chiffres.
    def replace_rib(match):
        value = match.group(0)
        return _mask_digits(value, keep=4) if is_valid_rib(value) else value

    text = re.sub(r"(?<!\d)(?:\d[ ]?){23}\d(?!\d)", replace_rib, text)

    # CIN marocaine.
    text = re.sub(
        r"(?i)(?<![A-Z0-9])[A-Z]{1,2}\d{5,8}(?![A-Z0-9])",
        lambda m: _mask_cin(m.group(0)),
        text,
    )

    # Téléphone marocain.
    text = re.sub(
        r"(?<!\w)(?:\+212|00212|0)[ .-]?[67](?:[ .-]?\d){8}(?!\d)",
        lambda m: _mask_phone(m.group(0)),
        text,
    )

    # Les adresses électroniques apparaissent souvent dans les corps d'e-mails.
    text = re.sub(
        r"(?i)(?<![\w.+-])[\w.+-]+@[a-z0-9.-]+\.[a-z]{2,}(?![\w.-])",
        lambda match: _mask_email(match.group(0)),
        text,
    )

    return text


def mask_sensitive_data(data: Any, key: str = "") -> Any:
    """Masque récursivement les données sensibles."""

    normalized_key = key.lower().replace("-", "_")

    if isinstance(data, dict):
        return {
            k: mask_sensitive_data(v, str(k))
            for k, v in data.items()
        }

    if isinstance(data, list):
        return [mask_sensitive_data(item, key) for item in data]

    if data is None:
        return None

    if normalized_key in {"cin", "numero_cin"}:
        return _mask_cin(str(data))

    if normalized_key in {"rib", "numero_rib"}:
        return _mask_digits(str(data), keep=4)

    if normalized_key in {"iban", "numero_iban"}:
        value = str(data)
        prefix = "MA" if value.upper().startswith("MA") else ""
        return _mask_digits(value, keep=4, prefix=prefix)

    if normalized_key in {"telephone", "phone", "numero_telephone"}:
        return _mask_phone(str(data))

    if normalized_key in {"email", "e_mail", "destinataire", "recipient", "sender"}:
        return _mask_email(str(data))

    if normalized_key in {"valeur", "nouvelle_valeur"}:
        return "[valeur masquée]"

    if normalized_key in {"adresse", "address", "postal_address"}:
        return "[adresse masquée]"

    if normalized_key in {"solde_mad", "balance", "account_balance"}:
        return "[solde masqué]"

    if isinstance(data, str):
        return _mask_text(data)

    return data
