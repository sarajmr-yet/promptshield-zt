"""Ajoute les mots de passe aux anciennes bases sans réinitialiser les données."""
import secrets

from common.database import create_schema, db_path, get_connection
from common.passwords import hash_password


def migrate_passwords(conn) -> dict[str, str]:
    """Ajoute des mots de passe temporaires aléatoires aux comptes sans empreinte."""
    columns = {
        row[1] for row in conn.execute("PRAGMA table_info(users)").fetchall()
    }
    if not columns:
        raise RuntimeError("Table users absente; créez d'abord la base avec scripts.seed_db.")
    if "password_hash" not in columns:
        conn.execute("ALTER TABLE users ADD COLUMN password_hash TEXT")
    if "token_version" not in columns:
        conn.execute(
            "ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0"
        )

    rows = conn.execute(
        "SELECT user_id, password_hash FROM users"
    ).fetchall()
    credentials = {}
    for row in rows:
        if row["password_hash"]:
            continue
        password = secrets.token_urlsafe(24)
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE user_id = ?",
            (hash_password(password), row["user_id"]),
        )
        credentials[row["user_id"]] = password
    return credentials


def main() -> None:
    path = db_path()
    with get_connection(path) as conn:
        create_schema(conn)
        credentials = migrate_passwords(conn)
        usernames = {
            row["user_id"]: row["username"]
            for row in conn.execute("SELECT user_id, username FROM users")
        }
    print(f"Migration terminée; les autres données sont conservées.")
    if credentials:
        print("Mots de passe initiaux temporaires (copiez-les maintenant; ils ne seront pas réaffichés) :")
        for user_id, password in credentials.items():
            print(f"  {usernames[user_id]}: {password}")


if __name__ == "__main__":
    main()
