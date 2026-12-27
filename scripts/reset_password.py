"""
Réinitialise le mot de passe d'UN compte, sans toucher au reste de la base.

À utiliser à la place de scripts.seed_db (qui réinitialise toute la base).
Le mot de passe est saisi de façon masquée : il n'apparaît ni à l'écran,
ni dans l'historique du terminal, ni dans Git.

Usage :
    python -m scripts.reset_password --list          # liste les comptes (sans secret)
    python -m scripts.reset_password u-cons-01       # par user_id ou par username
"""
import argparse
import getpass
import sqlite3
import sys
from pathlib import Path

from common.passwords import hash_password, verify_password

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "banqueatlas.db"
MIN_LENGTH = 10


def _connect() -> sqlite3.Connection:
    if not DB_PATH.exists():
        sys.exit(f"Base introuvable : {DB_PATH}")
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def list_accounts(conn: sqlite3.Connection) -> None:
    print(f"{'user_id':<12} {'username (identifiant de connexion)':<36} {'rôle':<14} nom affiché")
    for r in conn.execute("SELECT user_id, username, role, display_name FROM users ORDER BY role, user_id"):
        print(f"{r['user_id']:<12} {str(r['username']):<36} {r['role']:<14} {r['display_name'] or ''}")


def _check(password: str, stored: str) -> bool:
    """Vérifie le hash produit, quel que soit l'ordre des arguments de verify_password."""
    for args in ((password, stored), (stored, password)):
        try:
            if verify_password(*args):
                return True
        except Exception:  # noqa: BLE001 - ordre d'arguments inattendu
            continue
    return False


def reset(conn: sqlite3.Connection, account: str) -> None:
    row = conn.execute("SELECT user_id, username, role FROM users WHERE user_id = ? OR username = ?",
                       (account, account)).fetchone()
    if row is None:
        sys.exit(f"Aucun compte « {account} ». Lancez avec --list pour voir les comptes.")

    print(f"Compte : {row['user_id']}  |  identifiant de connexion : {row['username']}  |  rôle : {row['role']}")
    password = getpass.getpass(f"Nouveau mot de passe ({MIN_LENGTH} caractères minimum, rien ne s'affiche) : ")
    if len(password) < MIN_LENGTH:
        sys.exit(f"Mot de passe trop court (minimum {MIN_LENGTH} caractères). Rien n'a été modifié.")
    if getpass.getpass("Confirmez le mot de passe : ") != password:
        sys.exit("Les deux saisies ne correspondent pas. Rien n'a été modifié.")

    new_hash = hash_password(password)
    if not _check(password, new_hash):
        sys.exit("Vérification du hash impossible. Rien n'a été modifié.")

    # token_version + 1 : les anciennes sessions de ce compte deviennent invalides.
    with conn:
        conn.execute("UPDATE users SET password_hash = ?, token_version = COALESCE(token_version, 0) + 1 "
                     "WHERE user_id = ?", (new_hash, row["user_id"]))
    print(f"Mot de passe mis à jour. Connectez-vous avec l'identifiant « {row['username']} ».")


def main() -> None:
    parser = argparse.ArgumentParser(description="Réinitialise le mot de passe d'un seul compte.")
    parser.add_argument("account", nargs="?", help="user_id (ex. u-cons-01) ou username")
    parser.add_argument("--list", action="store_true", help="liste les comptes, sans aucun secret")
    args = parser.parse_args()
    conn = _connect()
    try:
        if args.list or not args.account:
            list_accounts(conn)
        else:
            reset(conn, args.account)
    finally:
        conn.close()


if __name__ == "__main__":
    main()
