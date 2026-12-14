"""Codes de récupération à usage unique et réinitialisation de mot de passe."""

import base64
import hashlib
import hmac
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone

from common.passwords import hash_password, verify_password

RECOVERY_CODE_COUNT = 10
RECOVERY_CODE_BYTES = 16  # 128 bits d'entropie minimum
MAX_FAILED_ATTEMPTS = 5
ATTEMPT_WINDOW = timedelta(minutes=15)
LOCK_DURATION = timedelta(minutes=15)


class RecoveryError(Exception):
    """Réauthentification ou validation de récupération refusée."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(value: datetime) -> str:
    return value.isoformat(timespec="seconds")


def _normalize_code(code: str) -> str:
    if not isinstance(code, str):
        return ""
    return re.sub(r"[-\s]", "", code).upper()


def _format_code(raw: bytes) -> str:
    value = base64.b32encode(raw).decode("ascii").rstrip("=")
    return "-".join(value[index:index + 4] for index in range(0, len(value), 4))


def _code_digest(normalized: str, salt: bytes) -> str:
    return hashlib.sha256(salt + normalized.encode("ascii", errors="ignore")).hexdigest()


def _audit(conn, event: str, user_id: str | None, occurred_at: str, details: str = ""):
    conn.execute(
        "INSERT INTO auth_audit(event, user_id, occurred_at, details) VALUES (?, ?, ?, ?)",
        (event, user_id, occurred_at, details),
    )


def generate_recovery_codes(
    conn: sqlite3.Connection,
    user_id: str,
    current_password: str,
) -> list[str]:
    """Réauthentifie, invalide les anciens codes et retourne 10 nouveaux codes une seule fois."""
    conn.execute("BEGIN IMMEDIATE")
    now = _stamp(_now())
    user = conn.execute(
        "SELECT password_hash FROM users WHERE user_id = ?", (user_id,)
    ).fetchone()
    if user is None or not verify_password(current_password, user["password_hash"]):
        _audit(conn, "recovery_codes_generation_failed", user_id, now)
        conn.commit()
        raise RecoveryError("Mot de passe actuel incorrect.")

    previous = conn.execute(
        "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
        (user_id,),
    ).fetchone()[0]
    codes = []
    unique = set()
    while len(codes) < RECOVERY_CODE_COUNT:
        code = _format_code(secrets.token_bytes(RECOVERY_CODE_BYTES))
        if code in unique:
            continue
        unique.add(code)
        codes.append(code)

    conn.execute(
        "UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
        (now, user_id),
    )
    for code in codes:
        normalized = _normalize_code(code)
        salt = secrets.token_bytes(16)
        conn.execute(
            """
            INSERT INTO recovery_codes(user_id, code_hash, salt, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (user_id, _code_digest(normalized, salt), salt.hex(), now),
        )

    _audit(
        conn,
        "recovery_codes_rotated" if previous else "recovery_codes_generated",
        user_id,
        now,
    )
    conn.commit()
    return codes


def _attempt_key(username: str) -> str:
    normalized = username.strip().casefold() if isinstance(username, str) else ""
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _record_failed_attempt(conn, key: str, now: datetime, window_started: str | None):
    if window_started:
        try:
            window_time = datetime.fromisoformat(window_started)
        except ValueError:
            window_time = now
    else:
        window_time = now

    if now - window_time > ATTEMPT_WINDOW:
        failures = 1
        window_time = now
    else:
        row = conn.execute(
            "SELECT failed_count FROM recovery_attempts WHERE username_key = ?",
            (key,),
        ).fetchone()
        failures = (int(row["failed_count"]) if row else 0) + 1

    locked_until = _stamp(now + LOCK_DURATION) if failures >= MAX_FAILED_ATTEMPTS else None
    conn.execute(
        """
        INSERT INTO recovery_attempts(username_key, failed_count, window_started, locked_until)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(username_key) DO UPDATE SET
            failed_count=excluded.failed_count,
            window_started=excluded.window_started,
            locked_until=excluded.locked_until
        """,
        (key, failures, _stamp(window_time), locked_until),
    )


def reset_password(
    conn: sqlite3.Connection,
    username: str,
    recovery_code: str,
    new_password: str,
    confirm_password: str,
) -> bool:
    """Réinitialise atomiquement le mot de passe et révoque les JWT antérieurs.

    Retourne False pour un identifiant/code invalide ou verrouillé, sans révéler
    si le compte existe. Les erreurs de nouveau mot de passe ne consomment pas le code.
    """
    if new_password != confirm_password:
        raise RecoveryError("Les nouveaux mots de passe ne correspondent pas.")
    try:
        new_hash = hash_password(new_password)
    except ValueError as exc:
        raise RecoveryError(str(exc)) from exc

    normalized_username = username.strip().casefold() if isinstance(username, str) else ""
    normalized_code = _normalize_code(recovery_code)
    code_shape_ok = bool(re.fullmatch(r"[A-Z2-7]{26}", normalized_code))
    now = _now()
    now_text = _stamp(now)
    key = _attempt_key(normalized_username)

    conn.execute("BEGIN IMMEDIATE")
    attempt = conn.execute(
        "SELECT failed_count, window_started, locked_until FROM recovery_attempts WHERE username_key = ?",
        (key,),
    ).fetchone()
    if attempt and attempt["locked_until"]:
        try:
            locked_until = datetime.fromisoformat(attempt["locked_until"])
        except ValueError:
            locked_until = now
        if locked_until > now:
            _audit(conn, "password_recovery_locked", None, now_text)
            conn.commit()
            return False

    user = conn.execute(
        "SELECT user_id FROM users WHERE lower(username) = ?",
        (normalized_username,),
    ).fetchone() if normalized_username else None

    candidates = []
    if user is not None and code_shape_ok:
        candidates = conn.execute(
            """
            SELECT id, code_hash, salt FROM recovery_codes
            WHERE user_id = ? AND used_at IS NULL ORDER BY id
            """,
            (user["user_id"],),
        ).fetchall()

    match_id = None
    # Toujours effectuer 10 comparaisons, y compris pour un compte inconnu.
    dummy_salt = bytes(16)
    dummy_hash = _code_digest("A" * 26, dummy_salt)
    for index in range(RECOVERY_CODE_COUNT):
        if index < len(candidates):
            row = candidates[index]
            try:
                salt = bytes.fromhex(row["salt"])
            except ValueError:
                salt = dummy_salt
            expected_hash = row["code_hash"]
            row_id = row["id"]
        else:
            salt = dummy_salt
            expected_hash = dummy_hash
            row_id = None
        candidate_hash = _code_digest(normalized_code, salt)
        if (
            code_shape_ok
            and row_id is not None
            and hmac.compare_digest(candidate_hash, expected_hash)
        ):
            match_id = row_id

    if user is None or match_id is None:
        _record_failed_attempt(
            conn,
            key,
            now,
            attempt["window_started"] if attempt else None,
        )
        _audit(
            conn,
            "password_recovery_failed",
            user["user_id"] if user else None,
            now_text,
        )
        conn.commit()
        return False

    conn.execute(
        "UPDATE recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL",
        (now_text, match_id),
    )
    if conn.execute("SELECT changes()").fetchone()[0] != 1:
        _record_failed_attempt(
            conn,
            key,
            now,
            attempt["window_started"] if attempt else None,
        )
        _audit(conn, "password_recovery_failed", user["user_id"], now_text)
        conn.commit()
        return False

    conn.execute(
        "UPDATE users SET password_hash = ?, token_version = token_version + 1 WHERE user_id = ?",
        (new_hash, user["user_id"]),
    )
    conn.execute("DELETE FROM recovery_attempts WHERE username_key = ?", (key,))
    _audit(conn, "password_recovery_succeeded", user["user_id"], now_text)
    _audit(conn, "sessions_revoked", user["user_id"], now_text)
    conn.commit()
    return True
