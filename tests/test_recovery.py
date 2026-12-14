"""Tests des codes de récupération et de la réinitialisation du mot de passe."""

from concurrent.futures import ThreadPoolExecutor

import pytest

from common.database import get_connection
from common.recovery import (
    MAX_FAILED_ATTEMPTS,
    RecoveryError,
    generate_recovery_codes,
    reset_password,
)
from common.passwords import verify_password
from proxy.identity import AuthError, verify_token
from scripts.seed_db import demo_password_for_user
from ui.auth import login


def test_generation_produit_dix_codes_uniques_de_128_bits_et_hashes(conn):
    codes = generate_recovery_codes(
        conn, "u-cli-C001", demo_password_for_user("u-cli-C001")
    )

    assert len(codes) == 10
    assert len(set(codes)) == 10
    assert all(len(code.replace("-", "")) == 26 for code in codes)
    assert all(set(code.replace("-", "")) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for code in codes)

    stored = conn.execute(
        "SELECT code_hash, salt, used_at FROM recovery_codes WHERE user_id = 'u-cli-C001'"
    ).fetchall()
    assert len(stored) == 10
    assert all(row["used_at"] is None for row in stored)
    for code in codes:
        normalized = code.replace("-", "")
        assert all(normalized not in row["code_hash"] for row in stored)
        assert all(normalized not in row["salt"] for row in stored)


def test_generation_requires_reauthentication_and_rotation_invalidates_old_codes(conn):
    codes = generate_recovery_codes(
        conn, "u-cli-C001", demo_password_for_user("u-cli-C001")
    )
    with pytest.raises(RecoveryError):
        generate_recovery_codes(conn, "u-cli-C001", "mauvais mot de passe")

    new_codes = generate_recovery_codes(
        conn, "u-cli-C001", demo_password_for_user("u-cli-C001")
    )
    assert len(new_codes) == 10
    assert conn.execute(
        "SELECT COUNT(*) FROM recovery_codes WHERE user_id='u-cli-C001' AND used_at IS NULL"
    ).fetchone()[0] == 10
    assert not reset_password(
        conn, "amine.berrada", codes[0], "NouvellePhrase#2026", "NouvellePhrase#2026"
    )


def test_admin_cannot_generate_another_users_codes_with_own_password(conn):
    with pytest.raises(RecoveryError):
        generate_recovery_codes(
            conn, "u-cons-01", demo_password_for_user("u-admin")
        )
    assert conn.execute(
        "SELECT COUNT(*) FROM recovery_codes WHERE user_id='u-cons-01'"
    ).fetchone()[0] == 0


def test_recovery_refuses_invalid_used_and_other_users_codes(conn):
    amine_codes = generate_recovery_codes(
        conn, "u-cli-C001", demo_password_for_user("u-cli-C001")
    )
    nadia_codes = generate_recovery_codes(
        conn, "u-cons-01", demo_password_for_user("u-cons-01")
    )
    assert not reset_password(
        conn, "amine.berrada", "BAD-CODE", "NouvellePhrase#2026", "NouvellePhrase#2026"
    )
    assert not reset_password(
        conn, "nadia.elamrani", amine_codes[0], "NouvellePhrase#2026", "NouvellePhrase#2026"
    )
    assert reset_password(
        conn, "nadia.elamrani", nadia_codes[0], "NouvellePhrase#2026", "NouvellePhrase#2026"
    )
    assert not reset_password(
        conn, "nadia.elamrani", nadia_codes[0], "AutrePhrase#2026", "AutrePhrase#2026"
    )


def test_password_validation_does_not_consume_code(conn):
    codes = generate_recovery_codes(
        conn, "u-cli-C001", demo_password_for_user("u-cli-C001")
    )
    with pytest.raises(RecoveryError):
        reset_password(conn, "amine.berrada", codes[0], "court", "court")
    with pytest.raises(RecoveryError, match="ne correspondent pas"):
        reset_password(conn, "amine.berrada", codes[0], "NouvellePhrase#2026", "AutrePhrase#2026")

    assert conn.execute(
        "SELECT used_at FROM recovery_codes WHERE user_id='u-cli-C001' ORDER BY id LIMIT 1"
    ).fetchone()[0] is None
    assert reset_password(
        conn, "amine.berrada", codes[0], "NouvellePhrase#2026", "NouvellePhrase#2026"
    )


def test_reset_changes_password_revokes_old_sessions_and_allows_normal_login(conn):
    token, old_session = login(
        "amine.berrada", demo_password_for_user("u-cli-C001")
    )
    codes = generate_recovery_codes(
        conn, "u-cli-C001", demo_password_for_user("u-cli-C001")
    )

    assert reset_password(
        conn, "amine.berrada", codes[0], "NouvellePhrase#2026", "NouvellePhrase#2026"
    )
    with pytest.raises(AuthError, match="révoquée"):
        verify_token(token, conn)

    _, new_session = login("amine.berrada", "NouvellePhrase#2026")
    assert new_session.user_id == old_session.user_id
    assert new_session.session_id != old_session.session_id
    row = conn.execute(
        "SELECT password_hash, token_version FROM users WHERE user_id='u-cli-C001'"
    ).fetchone()
    assert verify_password("NouvellePhrase#2026", row["password_hash"])
    assert row["token_version"] == 1


def test_recovery_limits_failed_attempts_and_does_not_reveal_account(conn):
    codes = generate_recovery_codes(
        conn, "u-cli-C001", demo_password_for_user("u-cli-C001")
    )
    results = [
        reset_password(
            conn,
            "amine.berrada",
            "BAD-CODE",
            "NouvellePhrase#2026",
            "NouvellePhrase#2026",
        )
        for _ in range(MAX_FAILED_ATTEMPTS)
    ]
    assert results == [False] * MAX_FAILED_ATTEMPTS
    assert not reset_password(
        conn, "amine.berrada", codes[0], "NouvellePhrase#2026", "NouvellePhrase#2026"
    )
    assert not reset_password(
        conn, "compte-inconnu", "BAD-CODE", "NouvellePhrase#2026", "NouvellePhrase#2026"
    )


def test_two_simultaneous_resets_can_consume_code_only_once(conn):
    codes = generate_recovery_codes(
        conn, "u-cli-C001", demo_password_for_user("u-cli-C001")
    )
    from common.database import db_path

    def attempt(password):
        with get_connection(db_path()) as separate_conn:
            return reset_password(
                separate_conn,
                "amine.berrada",
                codes[0],
                password,
                password,
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, ["NouvellePhrase#2026", "AutrePhrase#2026"]))
    assert sorted(results) == [False, True]
    assert conn.execute(
        "SELECT COUNT(*) FROM recovery_codes WHERE user_id='u-cli-C001' AND used_at IS NOT NULL"
    ).fetchone()[0] == 1


def test_auth_audit_does_not_contain_passwords_or_recovery_codes(conn):
    password = demo_password_for_user("u-cli-C001")
    codes = generate_recovery_codes(conn, "u-cli-C001", password)
    reset_password(
        conn, "amine.berrada", codes[0], "NouvellePhrase#2026", "NouvellePhrase#2026"
    )
    rows = conn.execute("SELECT event, details FROM auth_audit").fetchall()
    serialized = repr([tuple(row) for row in rows])
    assert "recovery_codes_generated" in serialized
    assert "password_recovery_succeeded" in serialized
    assert "sessions_revoked" in serialized
    assert password not in serialized
    assert codes[0] not in serialized
