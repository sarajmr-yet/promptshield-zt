"""Hashage et vérification des mots de passe de l'application."""
import base64
import hashlib
import hmac
import secrets

_SCHEME = "pbkdf2_sha256"
_ITERATIONS = 600_000
_SALT_BYTES = 16
_KEY_BYTES = 32
_MAX_PASSWORD_LENGTH = 1024


def hash_password(password: str) -> str:
    """Retourne une empreinte PBKDF2 avec un sel aléatoire propre au mot de passe."""
    if not isinstance(password, str) or not 12 <= len(password) <= _MAX_PASSWORD_LENGTH:
        raise ValueError("Le mot de passe doit contenir entre 12 et 1024 caractères.")
    salt = secrets.token_bytes(_SALT_BYTES)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, _ITERATIONS, dklen=_KEY_BYTES
    )
    salt_text = base64.urlsafe_b64encode(salt).decode("ascii")
    return "$".join((_SCHEME, str(_ITERATIONS), salt_text, digest.hex()))


def verify_password(password: str, encoded: str) -> bool:
    """Vérifie une empreinte sans révéler si le nom d'utilisateur existe."""
    if not isinstance(password, str) or not password or len(password) > _MAX_PASSWORD_LENGTH:
        return False
    if not isinstance(encoded, str):
        return False

    try:
        scheme, rounds_text, salt_text, digest_text = encoded.split("$", 3)
        rounds = int(rounds_text)
        if scheme != _SCHEME or not 100_000 <= rounds <= 1_000_000:
            return False
        salt = base64.urlsafe_b64decode(salt_text.encode("ascii"))
        expected = bytes.fromhex(digest_text)
        if len(salt) != _SALT_BYTES or len(expected) != _KEY_BYTES:
            return False
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, rounds, dklen=_KEY_BYTES
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError, UnicodeError):
        return False


# Coût similaire pour les noms d'utilisateur inexistants et les mots de passe erronés.
DUMMY_PASSWORD_HASH = hash_password("PromptShield-Dummy-Password")
