"""Dashboard PromptShield-ZT : statistiques réelles et activité de sécurité."""

import json
from pathlib import Path

import streamlit as st

from common.database import get_connection
from proxy.guard import LOG_PATH


def _load_decisions(user_id: str, role: str) -> list[dict]:
    """Charge les décisions de sécurité sans exposer les arguments bruts."""
    if not LOG_PATH.exists():
        return []

    decisions = []

    try:
        with LOG_PATH.open("r", encoding="utf-8") as file:
            for line in file:
                try:
                    entry = json.loads(line)
                except (json.JSONDecodeError, TypeError):
                    continue

                # Un administrateur consulte toutes les décisions.
                # Les autres rôles ne consultent que leurs propres décisions.
                if role != "administrateur" and entry.get("user") != user_id:
                    continue

                decisions.append({
                    "Date": entry.get("time", "Inconnue"),
                    "Outil": entry.get("tool", "Inconnu"),
                    "Décision": entry.get("decision", "Inconnue"),
                    "Règle": entry.get("rule") or "—",
                })

    except OSError:
        return []

    return decisions


def show_dashboard(session):
    """Affiche le tableau de bord selon l'identité de la session."""

    is_admin = session.role == "administrateur"

    st.title("Tableau de bord")
    st.caption("Vue d'ensemble de la sécurité et de l'activité PromptShield-ZT.")

    # --------------------------------------------------------
    # INFORMATIONS DE SESSION
    # --------------------------------------------------------

    st.markdown("### Votre espace")

    col_user, col_role, col_task = st.columns(3)

    with col_user:
        st.metric("Utilisateur", session.user_id)

    with col_role:
        st.metric("Rôle", session.role.capitalize())

    with col_task:
        st.metric(
            "Tâche active",
            session.task.replace("_", " ").capitalize(),
        )

    st.divider()

    # --------------------------------------------------------
    # DONNÉES DE LA BASE
    # --------------------------------------------------------

    try:
        with get_connection() as conn:

            if is_admin:
                executed_count = conn.execute(
                    "SELECT COUNT(*) FROM tool_audit"
                ).fetchone()[0]

                pending_count = conn.execute(
                    "SELECT COUNT(*) FROM pending_approvals WHERE status = 'PENDING'"
                ).fetchone()[0]

            else:
                executed_count = conn.execute(
                    "SELECT COUNT(*) FROM tool_audit WHERE user_id = ?",
                    (session.user_id,),
                ).fetchone()[0]

                pending_count = conn.execute(
                    """
                    SELECT COUNT(*)
                    FROM pending_approvals
                    WHERE status = 'PENDING' AND requested_by = ?
                    """,
                    (session.user_id,),
                ).fetchone()[0]

    except Exception:
        st.error("Impossible de lire les statistiques.")
        return

    # --------------------------------------------------------
    # DÉCISIONS DU PROXY
    # --------------------------------------------------------

    decisions = _load_decisions(session.user_id, session.role)

    counts = {
        "ALLOW": 0,
        "DENY": 0,
        "PENDING": 0,
    }

    for item in decisions:
        decision = item["Décision"]
        if decision in counts:
            counts[decision] += 1

    st.markdown("### Indicateurs de sécurité")

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric("Actions autorisées", counts["ALLOW"])

    with col2:
        st.metric("Actions refusées", counts["DENY"])

    with col3:
        st.metric("En attente", pending_count)

    with col4:
        st.metric("Outils exécutés", executed_count)

    st.caption(
        "Les décisions proviennent du journal du proxy. "
        "Les exécutions proviennent de la base SQLite."
    )

    st.divider()

    # --------------------------------------------------------
    # ACTIVITÉ RÉCENTE
    # --------------------------------------------------------

    st.markdown("### Activité récente")

    if decisions:
        recent = list(reversed(decisions[-10:]))

        st.dataframe(
            recent,
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info(
            "Aucune décision enregistrée pour cette session "
            "ou aucun journal disponible."
        )

    # --------------------------------------------------------
    # INFORMATIONS COMPLÉMENTAIRES
    # --------------------------------------------------------

    if is_admin:
        st.markdown("### Supervision")

        st.info(
            "Vous disposez du profil administrateur. "
            "Vous pouvez superviser les demandes d'approbation "
            "depuis la page dédiée."
        )
    else:
        st.markdown("### Protection Zero Trust")

        st.success(
            "Vos actions restent soumises aux règles de votre rôle "
            "et de votre tâche active."
        )
