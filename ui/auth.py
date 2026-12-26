
"""Authentification de démonstration et gestion des sessions Streamlit."""

from pathlib import Path

import streamlit as st
import yaml

from common.database import get_connection
from common.passwords import DUMMY_PASSWORD_HASH, verify_password
from proxy.identity import AuthError, carry_over_state, issue_token, verify_token


ROOT = Path(__file__).resolve().parent.parent
POLICY_PATH = ROOT / "config" / "policy.yaml"


def load_policy():
    """Charge les règles de sécurité depuis policy.yaml."""
    with POLICY_PATH.open("r", encoding="utf-8") as file:
        return yaml.safe_load(file)


def get_allowed_tasks(role: str, policy: dict) -> dict:
    """Retourne uniquement les tâches dont tous les outils sont autorisés."""
    role_permissions = policy.get("roles", {}).get(role, {})
    available_tasks = {}

    for task, required_tools in policy.get("tasks", {}).items():
        if all(tool in role_permissions for tool in required_tools):
            available_tasks[task] = required_tools

    return available_tasks


def login(username: str, password: str):
    """Vérifie les identifiants puis choisit une tâche initiale sûre pour le JWT."""
    normalized_username = username.strip().casefold() if isinstance(username, str) else ""
    with get_connection() as conn:
        user = None
        if normalized_username:
            user = conn.execute(
                """
                SELECT user_id, role, password_hash, token_version
                FROM users
                WHERE lower(username) = ?
                """,
                (normalized_username,),
            ).fetchone()

        stored_hash = user["password_hash"] if user else DUMMY_PASSWORD_HASH
        password_ok = verify_password(password, stored_hash)
        if user is None or not password_ok:
            raise AuthError("Identifiant ou mot de passe incorrect.")

        policy = load_policy()
        allowed_tasks = get_allowed_tasks(user["role"], policy)
        task = (
            "consulter_dossier"
            if "consulter_dossier" in allowed_tasks
            else next(iter(allowed_tasks), None)
        )
        if task is None:
            raise AuthError("Aucune tâche n'est autorisée pour ce compte.")

        token = issue_token(
            user_id=user["user_id"],
            task=task,
            token_version=user["token_version"],
        )
        session = verify_token(token, conn)

    return token, session


def switch_task(user_id: str, task: str):
    """Émet une nouvelle session pour une tâche permise au rôle en base."""
    with get_connection() as conn:
        user = conn.execute(
            "SELECT user_id, role, token_version FROM users WHERE user_id = ?", (user_id,)
        ).fetchone()
        if user is None:
            raise AuthError("Compte introuvable. Veuillez vous reconnecter.")

        allowed_tasks = get_allowed_tasks(user["role"], load_policy())
        if not isinstance(task, str) or task not in allowed_tasks:
            raise AuthError("Cette tâche n'est pas autorisée pour ce compte.")

        token = issue_token(
            user_id=user["user_id"],
            task=task,
            token_version=user["token_version"],
        )
        session = verify_token(token, conn)

    return token, session


def logout():
    """Ferme la session de démonstration."""
    st.session_state.pop("jwt_token", None)
    st.session_state.pop("user_session", None)
    st.session_state.pop("authenticated", None)
    st.session_state.pop("recovery_codes_once", None)


def require_authentication():
    """Vérifie que l'utilisateur possède une session active."""
    if not st.session_state.get("authenticated"):
        st.warning("Veuillez vous connecter pour accéder à cette page.")
        st.stop()

    token = st.session_state.get("jwt_token")
    previous_session = st.session_state.get("user_session")

    try:
        with get_connection() as conn:
            session = verify_token(token, conn)

        # La session est reconstruite à chaque réexécution : on garde son état de sécurité
        # (contenu externe lu, cibles non fiables, quotas) pour le même utilisateur.
        session = carry_over_state(previous_session, session)
        st.session_state["user_session"] = session
        return session

    except AuthError:
        logout()
        st.error("Votre session est invalide ou a expiré. Veuillez vous reconnecter.")
        st.stop()
