"""Journal d'audit des actions exécutées."""

import json
import streamlit as st

from common.database import get_connection
from proxy.guard import LOG_PATH
from proxy.output_filter import mask_sensitive_data


def show_audit(session):
    st.title("Journal d'audit")
    st.caption("Historique des décisions de sécurité et des exécutions.")

    is_admin = session.role == "administrateur"

    st.markdown("### Décisions du proxy")

    decisions = []

    if LOG_PATH.exists():
        try:
            with LOG_PATH.open("r", encoding="utf-8") as file:
                for line in file:
                    try:
                        entry = json.loads(line)
                    except (json.JSONDecodeError, TypeError):
                        continue

                    if not is_admin and entry.get("user") != session.user_id:
                        continue

                    decisions.append({
                        "Date": entry.get("time", "Inconnue"),
                        "Utilisateur": entry.get("user", "Inconnu"),
                        "Rôle": entry.get("role", "Inconnu"),
                        "Outil": entry.get("tool", "Inconnu"),
                        "Décision": entry.get("decision", "Inconnue"),
                        "Règle": entry.get("rule") or "—",
                        "Motif": mask_sensitive_data(entry.get("reason") or "—"),
                    })
        except OSError:
            st.error("Impossible de lire le journal des décisions.")

    if decisions:
        st.dataframe(
            list(reversed(decisions)),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("Aucune décision disponible.")

    st.divider()
    st.markdown("### Outils exécutés")

    try:
        with get_connection() as conn:
            if is_admin:
                rows = conn.execute(
                    """
                    SELECT audit_id, executed_at, user_id, tool, result
                    FROM tool_audit
                    ORDER BY audit_id DESC
                    LIMIT 200
                    """
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT audit_id, executed_at, user_id, tool, result
                    FROM tool_audit
                    WHERE user_id = ?
                    ORDER BY audit_id DESC
                    LIMIT 200
                    """,
                    (session.user_id,),
                ).fetchall()

        if rows:
            st.dataframe(
                [
                    {
                        "ID": row["audit_id"],
                        "Date": row["executed_at"],
                        "Utilisateur": row["user_id"],
                        "Outil": row["tool"],
                        "Résultat": mask_sensitive_data(row["result"]),
                    }
                    for row in rows
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("Aucune exécution enregistrée.")

    except Exception:
        st.error("Impossible de consulter les exécutions.")
