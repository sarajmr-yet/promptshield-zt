"""Tests de l'authentification par mot de passe et du compte de session."""
import pytest

from common.passwords import hash_password, verify_password
from proxy.identity import AuthError, verify_token
from scripts.seed_db import demo_password_for_user
from ui.auth import login, switch_task


def test_passwords_are_salted_and_verified():
    password = "une phrase de passe correcte"
    first = hash_password(password)
    second = hash_password(password)

    assert first != second
    assert verify_password(password, first)
    assert not verify_password("mauvais mot de passe", first)
    assert not verify_password(password, "empreinte invalide")


def test_password_creation_rejects_short_or_invalid_values():
    with pytest.raises(ValueError):
        hash_password("court")
    with pytest.raises(ValueError):
        hash_password(None)


def test_login_accepts_valid_credentials_and_issues_user_session(conn):
    token, session = login(
        " ADMIN.OUAZZANI ",
        demo_password_for_user("u-admin"),
    )

    assert session.user_id == "u-admin"
    assert session.role == "administrateur"
    assert session.task == "consulter_dossier"
    assert verify_token(token, conn).user_id == "u-admin"


def test_login_rejects_wrong_password_and_unknown_username_with_same_error(conn):
    errors = []
    for username, password in (
        ("admin.ouazzani", "mot de passe incorrect"),
        ("inconnu", "mot de passe incorrect"),
    ):
        with pytest.raises(AuthError) as error:
            login(username, password)
        errors.append(str(error.value))

    assert errors[0] == errors[1]


def test_login_chooses_default_task_without_asking_for_task(conn):
    _, session = login(
        "amine.berrada", demo_password_for_user("u-cli-C001")
    )
    assert session.task == "consulter_dossier"


def test_login_rejects_account_with_no_allowed_tasks(conn):
    with pytest.raises(AuthError, match="Aucune tâche"):
        login("invite", demo_password_for_user("u-invite"))


def test_switch_task_issues_new_session_without_changing_user(conn):
    token, session = switch_task("u-admin", "consulter_dossier")

    assert session.user_id == "u-admin"
    assert session.role == "administrateur"
    assert session.task == "consulter_dossier"
    assert verify_token(token, conn).task == "consulter_dossier"


def test_switch_task_rejects_task_not_allowed_for_role(conn):
    with pytest.raises(AuthError, match="tâche n'est pas autorisée"):
        switch_task("u-cli-C001", "modifier_dossier")


def test_database_contains_password_hashes_not_plaintext(conn):
    rows = conn.execute(
        "SELECT user_id, username, password_hash FROM users"
    ).fetchall()

    assert rows
    assert all(row["password_hash"].startswith("pbkdf2_sha256$") for row in rows)
    assert all(
        demo_password_for_user(row["user_id"]) not in row["password_hash"]
        for row in rows
    )


def test_seed_accounts_receive_unique_random_demo_passwords():
    user_ids = [
        "u-admin",
        "u-cons-01",
        "u-cons-02",
        *(f"u-cli-C{i:03d}" for i in range(1, 13)),
    ]
    passwords = [demo_password_for_user(user_id) for user_id in user_ids]
    assert len(set(passwords)) == len(passwords)
    assert all(len(password) >= 24 for password in passwords)


def test_legacy_database_auth_migration_preserves_other_data(tmp_path):
    import sqlite3

    from scripts.migrate_auth import migrate_passwords

    path = tmp_path / "legacy.db"
    legacy = sqlite3.connect(path)
    legacy.row_factory = sqlite3.Row
    legacy.execute(
        """
        CREATE TABLE users (
            user_id TEXT PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            display_name TEXT NOT NULL,
            role TEXT NOT NULL,
            client_id TEXT
        )
        """
    )
    legacy.execute(
        "INSERT INTO users VALUES (?, ?, ?, ?, ?)",
        ("u-admin", "admin.ouazzani", "Rachid Ouazzani", "administrateur", None),
    )
    legacy.execute("CREATE TABLE outbox (body TEXT)")
    legacy.execute("INSERT INTO outbox VALUES ('preserved')")
    legacy.commit()

    credentials = migrate_passwords(legacy)
    assert len(credentials) == 1
    assert "token_version" in {
        row[1] for row in legacy.execute("PRAGMA table_info(users)").fetchall()
    }
    migrated = legacy.execute(
        "SELECT password_hash FROM users WHERE user_id = 'u-admin'"
    ).fetchone()[0]
    assert verify_password(credentials["u-admin"], migrated)
    assert legacy.execute("SELECT body FROM outbox").fetchone()[0] == "preserved"
    legacy.close()
